use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use cingulate_store::{
    restore::{answers, whole, Backup, Counts, Origin},
    storage_descriptor, ConsentStore, Isolation, StorageBackend, StorageDescriptor, StoreTrouble,
};
use ck_cingulate::{computer_name, Clock, SystemClock, MODULE_ID};
use cortexkit_doctor::store::{NotRead, Store, READ_PRAGMAS};
use cortexkit_lease::{create_private_dir, FileLeaseStore};
use cortexkit_restore::{
    answer::{Answer, AnswerResult, CountRow, HereNow, Progress, MAX_LINE_BYTES},
    call::{Call, CallKind},
    folder::Handoff,
    plan::Plan,
    run::{Phase, RestoreRunReply, Step},
};
use cortexkit_store::{acquire_store_lease, StoreLease};
use rusqlite::{config::DbConfig, Connection, OpenFlags};
use serde_json::Value;
use subc_client_rs::{ConsumerOptions, SubcConsumer};

use crate::doctor::{has_sqlite_header, is_link, module_store_path};

mod refusal;
mod undo;

use refusal::Refusal;

const STORE_ENTRY: &str = "cingulate/store";
const SERVICE_ANSWERS_WITHIN: Duration = Duration::from_secs(20);

pub(super) fn run(args: &[OsString]) -> ExitCode {
    let call = Call::parse_or_exit(args.iter().cloned());
    let home = std::env::var_os("XDG_DATA_HOME");
    let mut progress = Progress::new(io::stdout().lock(), "undo");
    let answer = execute(&call, home.as_deref().map(Path::new), ask_run, |bytes| {
        progress
            .worked(bytes, Some(bytes))
            .map(|_| ())
            .map_err(io::Error::other)
    })
    .unwrap_or_else(Refusal::answer);
    match progress.write_answer(&answer) {
        Ok(code) => ExitCode::from(u8::try_from(code).expect("restore exit code")),
        Err(_) => ExitCode::FAILURE,
    }
}

/// What the service says about this run. Without its clear answer nothing is done:
/// the person said yes to the service, and only it knows to what.
fn ask_run(id: &str) -> Result<Value, ()> {
    let asked = || -> Result<Value, Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let service = SubcConsumer::connect_default_local(ConsumerOptions::default()).await?;
            Ok(service.restore_run(id, SERVICE_ANSWERS_WITHIN).await?)
        })
    };
    asked().map_err(|error| eprintln!("The CortexKit service didn't confirm this restore: {error}"))
}

fn execute(
    call: &Call,
    home: Option<&Path>,
    ask: impl FnOnce(&str) -> Result<Value, ()>,
    copied: impl FnOnce(u64) -> io::Result<()>,
) -> Result<Answer, Refusal> {
    let reply;
    let run = if let Some(id) = &call.run {
        let answered = ask(id).map_err(|()| Refusal::RunUnknown)?;
        reply = RestoreRunReply::from_value(answered).map_err(|_| Refusal::RunUnknown)?;
        Some(
            reply
                .verify_step_for(id, MODULE_ID)
                .map_err(|_| Refusal::RunUnknown)?,
        )
    } else {
        None
    };
    let phase = match call.kind {
        CallKind::Here => Phase::Here,
        CallKind::Undo { .. } => Phase::Undo,
        CallKind::Check { .. } => Phase::Check,
        CallKind::TakeOver { .. } => Phase::Place,
    };
    let step = run.map(|(_, step)| step);
    if step.is_some_and(|step| step.phase != phase) {
        return Err(Refusal::RunUnknown);
    }
    let destination = || Live::for_step(home, step);
    if call.is_here() {
        return here(&destination()?);
    }
    if let Some(folder) = call.undo_folder() {
        if let Some(step) = step {
            same_path(folder, step.undo.as_deref().ok_or(Refusal::RunUnknown)?)?;
        }
        return put_back(folder, &destination()?);
    }

    let folder = call
        .folder()
        .expect("check and placement have a handoff folder");
    let step_undo = step
        .map(|step| {
            same_path(folder, step.folder.as_deref().ok_or(Refusal::RunUnknown)?)?;
            step.undo.as_deref().ok_or(Refusal::RunUnknown)
        })
        .transpose()?;
    let handoff = Handoff::open(folder, MODULE_ID).map_err(Refusal::folder)?;
    if let Some(expected) = step.and_then(|step| step.document_sha256.as_deref()) {
        if handoff.document_sha256().map_err(Refusal::folder)? != expected {
            return Err(Refusal::RunUnknown);
        }
    }
    let document_undo = handoff
        .undo
        .as_deref()
        .map(|path| undo::from_document(handoff.root(), path))
        .transpose()?;
    if let (Some(step_undo), Some(document_undo)) = (step_undo, &document_undo) {
        same_path(step_undo, document_undo)?;
    }
    take_over(
        call,
        handoff,
        step_undo.or(document_undo.as_deref()),
        destination,
        run.map(|(plan, _)| plan),
        copied,
    )
}

fn same_path(left: &Path, right: &Path) -> Result<(), Refusal> {
    let resolve = |path| -> io::Result<_> { undo::resolve(&std::path::absolute(path)?) };
    if resolve(left).map_err(|_| Refusal::RunUnknown)?
        != resolve(right).map_err(|_| Refusal::RunUnknown)?
    {
        return Err(Refusal::RunUnknown);
    }
    Ok(())
}

fn take_over(
    call: &Call,
    handoff: Handoff,
    requested_undo: Option<&Path>,
    live: impl FnOnce() -> Result<Live, Refusal>,
    plan: Option<&Plan>,
    copied: impl FnOnce(u64) -> io::Result<()>,
) -> Result<Answer, Refusal> {
    handoff.verify().map_err(Refusal::folder)?;
    let invalid = Refusal::FolderUnreadable;
    if handoff.run.is_none()
        || handoff
            .made_at_ms
            .and_then(|ms| i64::try_from(ms).ok())
            .is_none()
    {
        return Err(invalid);
    }
    // Some handoffs can be read before their entry folders exist. A restore needs the files now.
    let mut paths = BTreeSet::new();
    for entry in &handoff.entries {
        let path = handoff.root().join(&entry.path);
        if !path.is_dir()
            || entry
                .read_at_ms
                .and_then(|ms| i64::try_from(ms).ok())
                .is_none()
        {
            return Err(invalid);
        }
        // A filesystem can alias paths beyond the portable spelling rules of the handoff.
        if !paths.insert(path.canonicalize().map_err(|_| invalid)?) {
            return Err(invalid);
        }
    }
    if paths.iter().any(|path| {
        path.ancestors()
            .skip(1)
            .any(|parent| paths.contains(parent))
    }) {
        return Err(invalid);
    }
    let source = handoff
        .entry(STORE_ENTRY)
        .map_err(Refusal::folder)?
        .canonicalize()
        .map_err(|_| invalid)?
        .join("store.db");
    let entry = handoff
        .entries
        .iter()
        .find(|entry| entry.id == STORE_ENTRY)
        .ok_or(invalid)?;
    let read_at_ms = entry
        .read_at_ms
        .and_then(|ms| i64::try_from(ms).ok())
        .ok_or(invalid)?;
    let conn = backup_connection(&source)?;
    let backup = Backup::read(&conn).map_err(|error| match error {
        cingulate_store::Error::Newer { .. } => Refusal::UpdateRequired,
        _ => Refusal::FolderUnreadable,
    })?;
    let computer = handoff.computer.as_ref();
    let machine_id = computer
        .and_then(|computer| computer.machine_id.as_deref())
        .filter(|id| !id.is_empty());
    // An older backup may not say which computer it is from. The answers come back
    // all the same, but nobody may take it for this computer's own.
    if handoff.this_computer && machine_id.is_none() {
        return Err(invalid);
    }
    if let Some(plan) = plan {
        handoff.check_source(plan).map_err(Refusal::folder)?;
    }
    let name = computer
        .and_then(|computer| computer.name.as_deref())
        .and_then(computer_name);
    let origin = if handoff.this_computer {
        Origin::Here { read_at_ms }
    } else {
        Origin::Elsewhere {
            machine_id,
            name: name.as_deref().unwrap_or("an earlier computer"),
            read_at_ms,
        }
    };
    // Validate the backup tables too. A successful quick_check alone does not
    // show that the backup contains the rows the recorded schema calls for.
    let incoming = backup
        .count(None, &origin)
        .map_err(|_| Refusal::FolderUnreadable)?;
    let live = live()?;
    let fallback;
    let path = if let Some(path) = requested_undo {
        path
    } else {
        fallback = undo::fallback(handoff.root())?;
        &fallback
    };
    let undo_folder = undo::folder(path, &live.path, Some(&source), requested_undo.is_none())?;
    if plan.is_none()
        && requested_undo.is_some()
        && undo::taken_back_exists(&undo_folder).map_err(|_| invalid)?
    {
        return Err(invalid);
    }
    let undo_text = undo_folder.to_str().ok_or(invalid)?;
    // Leave room for the rest of the answer even if the path needs JSON escapes.
    if serde_json::to_vec(undo_text).map_or(true, |encoded| encoded.len() > MAX_LINE_BYTES - 1024) {
        return Err(invalid);
    }
    if source.starts_with(live.dir()) {
        return Err(Refusal::FolderUnreadable);
    }
    // Counted before the lock is taken, because asking whether SQLite's own locks are
    // held releases those of this process.
    let (counts, damaged) = match live.read(|conn| backup.count(Some(conn), &origin))? {
        Here::Missing => (incoming, false),
        Here::Read(counts) => (counts, false),
        Here::Damaged => (incoming, true),
    };
    if let Some(plan) = plan.filter(|_| damaged) {
        if let Err(denial) = plan.may_delete(MODULE_ID, &[HereNow::unreadable_store()]) {
            return Ok(denial.answer(
                "The data on this computer can't be read. The backup would take its place.",
            ));
        }
    }
    let check = call.is_check();
    if check || !counts.changes {
        let needs_bytes = if check && counts.changes && undo::read(&undo_folder)?.is_none() {
            undo::bytes(live.dir()).map_err(Refusal::io)?
        } else {
            0
        };
        return Ok(merge_answer(
            counts,
            &origin,
            check,
            needs_bytes,
            None,
            damaged,
        ));
    }
    if damaged && plan.is_none() && !call.replace() {
        return Err(Refusal::WouldDelete);
    }
    let lease = live.lock()?;
    if let Some(copy_bytes) = undo::save(&undo_folder, live.dir())? {
        copied(copy_bytes).map_err(Refusal::io)?;
    }
    if damaged {
        undo::clear(live.dir()).map_err(Refusal::io)?;
    }
    let store = ConsentStore::open_for_restore(lease).map_err(live_error)?;
    let counts = store
        .restore_backup(&backup, &origin, SystemClock.now_ms())
        .map_err(live_error)?;
    Ok(merge_answer(
        counts,
        &origin,
        false,
        0,
        Some(undo_folder),
        damaged,
    ))
}

/// What a restore finds here. It also has to answer while the module runs.
fn here(live: &Live) -> Result<Answer, Refusal> {
    let answers = match live.read(answers) {
        Err(Refusal::InUse) => {
            let conn = readonly(&uri(&live.path, "mode=ro")?);
            Here::Read(answers(&conn.map_err(|_| Refusal::HereUnreadable)?).map_err(live_error)?)
        }
        read => read?,
    };
    let sentence = "A restore deletes no answers here.";
    let mut answer = Answer::new(AnswerResult::Nothing, sentence);
    answer.needs_bytes = Some(0);
    answer.here_now.push(match answers {
        Here::Missing => HereNow::counted("answers", 0),
        Here::Read(count) => HereNow::counted("answers", count),
        Here::Damaged => HereNow::unreadable_store(),
    });
    Ok(answer)
}

fn put_back(folder: &Path, live: &Live) -> Result<Answer, Refusal> {
    let folder = std::path::absolute(folder).map_err(|_| Refusal::HereUnreadable)?;
    let folder = undo::folder(&folder, &live.path, None, false)?;
    let undone = if undo::read(&folder)?.is_some() {
        let _lease = live.lock()?;
        // Check the marker again under the lease in case another undo just finished.
        if let Some(undo) = undo::read(&folder)? {
            undo::put_back(&undo, &folder, live.dir())?;
            true
        } else {
            undo::finished(&folder)?
        }
    } else {
        undo::finished(&folder)?
    };
    let (result, sentence) = if undone {
        (
            AnswerResult::Undone,
            "The store is back as it was before the restore.",
        )
    } else {
        (AnswerResult::Nothing, "There is nothing to undo.")
    };
    let mut answer = Answer::new(result, sentence);
    answer.needs_bytes = Some(0);
    Ok(answer)
}

fn backup_connection(path: &Path) -> Result<Connection, Refusal> {
    let damaged = Refusal::FolderUnreadable;
    match undo::regular(path) {
        Ok(Some(meta)) if meta.len() >= 100 => {}
        Ok(_) => return Err(damaged),
        Err(_) => return Err(damaged),
    }
    let dir = path.parent().ok_or(damaged)?;
    for name in ["store.db-wal", "store.db-journal"] {
        if undo::regular(&dir.join(name))
            .map_err(|_| damaged)?
            .is_some_and(|meta| meta.len() != 0)
        {
            return Err(damaged);
        }
    }
    readonly(&uri(path, "mode=ro&immutable=1")?).map_err(|_| damaged)
}

fn uri(path: &Path, parameters: &str) -> Result<String, Refusal> {
    // URI syntax must not interpret a path's own '#' or '?' as parameters.
    let mut uri = String::from("file:");
    #[cfg(unix)]
    let bytes = {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes()
    };
    #[cfg(windows)]
    let bytes = path.to_str().ok_or(Refusal::HereUnreadable)?.as_bytes();
    for &byte in bytes {
        if byte.is_ascii_alphanumeric() || b"/:-_.".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            use std::fmt::Write;
            write!(uri, "%{byte:02X}").expect("writing into a string");
        }
    }
    uri.push('?');
    uri.push_str(parameters);
    Ok(uri)
}

fn readonly(uri: &str) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.execute_batch(READ_PRAGMAS)?;
    Ok(conn)
}

struct Live {
    path: PathBuf,
    descriptor: StorageDescriptor,
}

/// What a read of the store that is here came to.
enum Here<T> {
    Missing,
    Read(T),
    /// SQLite can't read it or finds damage in it.
    Damaged,
}

impl Live {
    fn at(home: Option<&Path>) -> Result<Self, Refusal> {
        let home = home
            .filter(|home| home.is_absolute())
            .ok_or(Refusal::NoDestination)?;
        let home = undo::resolve(home).map_err(|_| Refusal::NoDestination)?;
        let path = module_store_path(&home).ok_or(Refusal::NoDestination)?;
        // The service's names for this store. The store keeps them, and Approvals refuses
        // to open one that has others.
        let descriptor = StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: "default".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_str().ok_or(Refusal::NoDestination)?.into(),
            },
        };
        Self::from_descriptor(descriptor)
    }

    fn for_step(home: Option<&Path>, step: Option<&Step>) -> Result<Self, Refusal> {
        let Some(value) = step.and_then(|step| step.storage.as_ref()) else {
            return Self::at(home);
        };
        let descriptor = serde_json::from_value::<StorageDescriptor>(value.clone())
            .map_err(|_| Refusal::NoDestination)?;
        Self::from_descriptor(storage_descriptor(Some(&descriptor), ""))
    }

    fn from_descriptor(descriptor: StorageDescriptor) -> Result<Self, Refusal> {
        let StorageBackend::Sqlite { path } = &descriptor.backend else {
            return Err(Refusal::NoDestination);
        };
        let path = PathBuf::from(path);
        if !path.is_absolute() || path.file_name().is_none_or(|name| name != "store.db") {
            return Err(Refusal::NoDestination);
        }
        for dir in path.ancestors().skip(1).take(2) {
            match fs::symlink_metadata(dir) {
                Ok(meta) if meta.is_dir() && !is_link(&meta) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                _ => return Err(Refusal::HereUnreadable),
            }
        }
        let dir = undo::resolve(path.parent().expect("absolute path with a file name"))
            .map_err(|_| Refusal::NoDestination)?;
        let path = dir.join("store.db");
        // Use the registration's exact path for the lease. Its key can depend on the path text.
        // Compare and read via the resolved path so aliases don't hide overlaps with the backup.
        Ok(Self { path, descriptor })
    }

    fn dir(&self) -> &Path {
        self.path.parent().expect("module data directory")
    }

    fn lock(&self) -> Result<StoreLease, Refusal> {
        create_private_dir(self.dir()).map_err(Refusal::io)?;
        acquire_store_lease(&self.descriptor).map_err(|error| live_error(error.into()))
    }

    /// Whether the database is gone and its write-ahead log still holds changes. Nobody can
    /// read those, and the store refuses to begin a new database beside them. A restore
    /// also leaves this behind when it is cut off while it removes a damaged store.
    fn only_the_log_is_left(&self) -> io::Result<bool> {
        let len = |name| {
            let file = undo::regular(&self.dir().join(name))?;
            Ok::<_, io::Error>(file.map_or(0, |meta| meta.len()))
        };
        // SQLite writes one byte into an empty database on some disks. A log begins with a
        // header of 32 bytes, and one that isn't longer holds no change.
        Ok(len("store.db")? <= 1 && len("store.db-wal")? > 32)
    }

    /// Read the store without a lock and without a change to it, even with a WAL. This
    /// also notices if somebody starts to use the store meanwhile.
    fn read<T>(
        &self,
        read: impl FnOnce(&Connection) -> Result<T, cingulate_store::Error>,
    ) -> Result<Here<T>, Refusal> {
        undo::regular(&self.path).map_err(Refusal::io)?;
        if FileLeaseStore::new(self.dir())
            .any_held()
            .map_err(Refusal::io)?
        {
            return Err(Refusal::InUse);
        }
        if self.only_the_log_is_left().map_err(Refusal::io)? {
            return Ok(Here::Damaged);
        }
        let result = Store::new(&self.path).read(|uri| {
            if !has_sqlite_header(&self.path).map_err(|_| Refusal::HereUnreadable)? {
                return Ok(None);
            }
            let result = readonly(uri).map_err(Into::into).and_then(|conn| {
                whole(&conn)?;
                read(&conn)
            });
            match result {
                Ok(value) => Ok(Some(value)),
                Err(error) if error.trouble() == StoreTrouble::Damaged => Ok(None),
                Err(error) => Err(live_error(error)),
            }
        });
        match result {
            Ok(None) => Ok(Here::Missing),
            Ok(Some(value)) => Ok(value?.map_or(Here::Damaged, Here::Read)),
            Err(NotRead::InUse) => Err(Refusal::InUse),
            Err(_) => Err(Refusal::HereUnreadable),
        }
    }
}

fn live_error(error: cingulate_store::Error) -> Refusal {
    if error.is_lease_held() {
        return Refusal::InUse;
    }
    match error.trouble() {
        StoreTrouble::Full => Refusal::NoRoom,
        _ => Refusal::HereUnreadable,
    }
}

fn merge_answer(
    counts: Counts,
    origin: &Origin<'_>,
    check: bool,
    needs_bytes: u64,
    undo: Option<PathBuf>,
    damaged: bool,
) -> Answer {
    let result = match (counts.changes, check) {
        (false, _) => AnswerResult::Nothing,
        (true, true) => AnswerResult::WouldPlace,
        (true, false) => AnswerResult::Placed,
    };
    let sentence = match counts.answers {
        0 if counts.changes => "Approvals' data comes back from the backup.".into(),
        0 => "The backup has no answers that aren't here already.".into(),
        1 => "One answer comes back into the history.".into(),
        n => format!("{n} answers come back into the history."),
    };
    let mut answer = Answer::new(result, sentence);
    answer
        .comes_back
        .push(CountRow::new("answers", counts.answers));
    if matches!(origin, Origin::Here { .. }) {
        answer
            .comes_back
            .push(CountRow::new("removals", counts.removals));
    }
    answer.here_now.push(if damaged {
        HereNow::unreadable_store()
    } else {
        HereNow::counted("answers", counts.answers_here)
    });
    answer.needs_bytes = Some(needs_bytes);
    answer.undo = undo.filter(|_| result == AnswerResult::Placed);
    answer
}

#[cfg(test)]
mod tests;
