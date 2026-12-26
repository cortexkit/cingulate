use std::{
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    process::ExitCode,
};

use cingulate_store::{
    restore::{Backup, Counts, Origin},
    ConsentStore, Isolation, StorageBackend, StorageDescriptor, StoreTrouble,
};
use ck_cingulate::{computer_name, Clock, SystemClock, MODULE_ID};
use cortexkit_doctor::store::{NotRead, Store, READ_PRAGMAS};
use cortexkit_lease::{create_private_dir, FileLeaseStore};
use cortexkit_store::{acquire_store_lease, StoreLease};
use rusqlite::{config::DbConfig, Connection, OpenFlags};

use crate::doctor::{is_link, module_store_path};

mod handoff;
mod undo;

use handoff::{Answer, Call, Count, Refusal};

pub(super) fn run(args: &[OsString]) -> ExitCode {
    let Some((call, run)) = handoff::parse(args) else {
        return handoff::wrong_call();
    };
    if let Some(run) = run {
        return handoff::answer(service_run(run));
    }
    let home = std::env::var_os("XDG_DATA_HOME");
    handoff::answer(
        execute(call, home.as_deref().map(Path::new), |bytes| {
            handoff::write_line(&handoff::Progress {
                progress: handoff::Work {
                    done: bytes,
                    total: bytes,
                    what: "undo",
                },
            })
        })
        .as_ref()
        .map(Outcome::answer)
        .map_err(|code| *code),
    )
}

fn service_run(_id: &std::ffi::OsStr) -> Result<Answer<'static>, Refusal> {
    // A restore from the service must not fall back to a restore by hand.
    Err(Refusal::RunUnknown)
}

fn execute(
    call: Call,
    home: Option<&Path>,
    copied: impl FnOnce(u64) -> io::Result<()>,
) -> Result<Outcome, Refusal> {
    let (folder, check) = match call {
        Call::Undo(folder) => return put_back(&folder, &Live::at(home)?),
        Call::Check(folder) => (folder, true),
        Call::Place(folder) => (folder, false),
    };
    let folder = folder
        .canonicalize()
        .map_err(|_| Refusal::FolderUnreadable)?;
    let handoff = handoff::read(&folder, MODULE_ID, "cingulate/store")?;
    let source = handoff.entry.join("store.db");
    let conn = backup_connection(&source)?;
    let backup = Backup::read(&conn).map_err(|error| match error {
        cingulate_store::Error::Newer { .. } => Refusal::UpdateRequired,
        _ => Refusal::FolderUnreadable,
    })?;
    let name = handoff.computer.name.as_deref().and_then(computer_name);
    let origin = if handoff.this_computer {
        Origin::Here {
            read_at_ms: handoff.read_at_ms,
        }
    } else {
        Origin::Elsewhere {
            machine_id: &handoff.computer.machine_id,
            name: name.as_deref().unwrap_or("an earlier computer"),
            read_at_ms: handoff.read_at_ms,
        }
    };
    // Validate the backup tables too. A successful quick_check alone does not
    // show that the backup contains the rows the recorded schema calls for.
    let incoming = backup
        .count(None, &origin)
        .map_err(|_| Refusal::FolderUnreadable)?;
    let live = Live::at(home)?;
    let fallback = folder.join("undo-cingulate");
    let undo_folder = undo::folder(
        handoff.undo.as_deref().unwrap_or(&fallback),
        &live.path,
        Some(&source),
        handoff.undo.is_none(),
    )?;
    let undo_text = handoff::undo_text(&undo_folder)?;
    if source.starts_with(live.dir()) {
        return Err(Refusal::FolderUnreadable);
    }
    if check || !incoming.changes {
        let counts = live.check(&backup, &origin, incoming)?;
        let needs_bytes = if check && counts.changes && undo::read(&undo_folder)?.is_none() {
            undo::bytes(live.dir()).map_err(Refusal::io)?
        } else {
            0
        };
        return Ok(Outcome::merge(counts, &origin, check, needs_bytes, None));
    }
    let lease = live.lock()?;
    if let Some(copy_bytes) = undo::save(&undo_folder, live.dir())? {
        copied(copy_bytes).map_err(Refusal::io)?;
    }
    let store = ConsentStore::open_for_restore(lease).map_err(live_error)?;
    let counts = store
        .restore_backup(&backup, &origin, SystemClock.now_ms())
        .map_err(live_error)?;
    Ok(Outcome::merge(
        counts,
        &origin,
        false,
        0,
        Some(undo_text.to_owned()),
    ))
}

fn put_back(folder: &Path, live: &Live) -> Result<Outcome, Refusal> {
    let folder = std::path::absolute(folder).map_err(|_| Refusal::HereUnreadable)?;
    let folder = undo::folder(&folder, &live.path, None, false)?;
    let Some(undo) = undo::read(&folder)? else {
        return Ok(Outcome::undo("nothing", "There is nothing to undo."));
    };
    let _lease = live.lock()?;
    undo::put_back(&undo, &folder, live.dir()).map_err(Refusal::io)?;
    Ok(Outcome::undo(
        "undone",
        "The store is back as it was before the restore.",
    ))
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
    // URI syntax must not interpret a path's own '#' or '?' as parameters.
    let mut uri = String::from("file:");
    #[cfg(unix)]
    let bytes = {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes()
    };
    #[cfg(windows)]
    let bytes = path.to_str().ok_or(damaged)?.as_bytes();
    for &byte in bytes {
        if byte.is_ascii_alphanumeric() || b"/:-_.".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            use std::fmt::Write;
            write!(uri, "%{byte:02X}").expect("writing into a string");
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    readonly(&uri).map_err(|_| damaged)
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
}

impl Live {
    fn at(home: Option<&Path>) -> Result<Self, Refusal> {
        let home = home
            .filter(|home| home.is_absolute())
            .ok_or(Refusal::NoDestination)?;
        let home = undo::resolve(home).map_err(|_| Refusal::NoDestination)?;
        let path = module_store_path(&home).ok_or(Refusal::NoDestination)?;
        for dir in path.ancestors().skip(1).take(2) {
            match fs::symlink_metadata(dir) {
                Ok(meta) if meta.is_dir() && !is_link(&meta) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                _ => return Err(Refusal::HereUnreadable),
            }
        }
        Ok(Self { path })
    }

    fn dir(&self) -> &Path {
        self.path.parent().expect("module data directory")
    }

    fn lock(&self) -> Result<StoreLease, Refusal> {
        create_private_dir(self.dir()).map_err(Refusal::io)?;
        let path = self.path.to_str().ok_or(Refusal::NoDestination)?;
        acquire_store_lease(&StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: "main".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite { path: path.into() },
        })
        .map_err(|error| live_error(error.into()))
    }

    fn check(
        &self,
        backup: &Backup<'_>,
        origin: &Origin<'_>,
        incoming: Counts,
    ) -> Result<Counts, Refusal> {
        undo::regular(&self.path).map_err(Refusal::io)?;
        if FileLeaseStore::new(self.dir())
            .any_held()
            .map_err(Refusal::io)?
        {
            return Err(Refusal::InUse);
        }
        // The read-only check also detects store use that starts while we count.
        // It never takes a lease or changes the live database, even with a WAL.
        match Store::new(&self.path).read(|uri| {
            let conn = readonly(uri)?;
            backup.count(Some(&conn), origin)
        }) {
            Ok(Some(counts)) => counts.map_err(live_error),
            Ok(None) => Ok(incoming),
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

struct Outcome {
    result: &'static str,
    sentence: String,
    counts: Option<Counts>,
    same_computer: bool,
    needs_bytes: u64,
    undo: Option<String>,
}

impl Outcome {
    fn merge(
        counts: Counts,
        origin: &Origin<'_>,
        check: bool,
        needs_bytes: u64,
        undo: Option<String>,
    ) -> Self {
        let result = match (counts.changes, check) {
            (false, _) => "nothing",
            (true, true) => "would_place",
            (true, false) => "placed",
        };
        let sentence = match counts.answers {
            0 => "The backup has no answers that aren't here already.".into(),
            1 => "One answer comes back into the history.".into(),
            n => format!("{n} answers come back into the history."),
        };
        Self {
            result,
            sentence,
            counts: Some(counts),
            same_computer: matches!(origin, Origin::Here { .. }),
            needs_bytes,
            undo: undo.filter(|_| result == "placed"),
        }
    }

    fn undo(result: &'static str, sentence: &str) -> Self {
        Self {
            result,
            sentence: sentence.into(),
            counts: None,
            same_computer: false,
            needs_bytes: 0,
            undo: None,
        }
    }

    fn answer(&self) -> Answer<'_> {
        let mut comes_back = Vec::new();
        let mut here_now = Vec::new();
        if let Some(counts) = &self.counts {
            comes_back.push(Count {
                what: "answers",
                count: counts.answers,
            });
            here_now.push(Count {
                what: "answers",
                count: counts.answers_here,
            });
            if self.same_computer {
                comes_back.push(Count {
                    what: "removals",
                    count: counts.removals,
                });
            }
        }
        Answer {
            result: self.result,
            code: self.result,
            sentence: self.sentence.clone(),
            comes_back,
            here_now,
            needs_bytes: self.needs_bytes,
            undo: self.undo.as_deref(),
        }
    }
}

#[cfg(test)]
mod tests;
