use std::{
    collections::BTreeMap,
    fs::{self, File, Metadata},
    io,
    path::{Component, Path, PathBuf},
};

use cortexkit_lease::{
    create_private_dir, create_private_file, durable_replace, sync_dir, verify_private,
};
use serde::{Deserialize, Serialize};

use super::refusal::Refusal;
use crate::doctor::is_link;

/// The database comes first, because it is the first to be removed and the last to be put
/// back. If that is cut off, a log without its database is noticed. A database without its
/// log looks whole, and only its newest changes are missing.
pub(super) const STORE_FILES: [&str; 4] =
    [DATABASE, "store.db-wal", "store.db-shm", "store.db-journal"];
const DATABASE: &str = "store.db";
const MARKER: &str = "undo.json";
const STAGED: &str = "undo.json.new";
const TAKEN_BACK: &str = "taken-back";

#[derive(Deserialize, Serialize)]
pub(super) struct Undo {
    files: BTreeMap<String, u64>,
}

/// Keep the copy separate from the store (and from the backup it came from).
pub(super) fn folder(
    path: &Path,
    live: &Path,
    backup: Option<&Path>,
    may_create: bool,
) -> Result<PathBuf, Refusal> {
    let invalid = if backup.is_some() {
        Refusal::FolderUnreadable
    } else {
        Refusal::HereUnreadable
    };
    if path.components().any(|part| part == Component::ParentDir) {
        return Err(invalid);
    }
    let resolved = resolve(path).map_err(|_| invalid)?;
    let live_parent = resolve(live.parent().ok_or(invalid)?).map_err(|_| invalid)?;
    if resolved.starts_with(live_parent)
        || backup.is_some_and(|backup| backup.starts_with(&resolved))
    {
        return Err(invalid);
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() && !is_link(&meta) => {}
        Err(error) if may_create && error.kind() == io::ErrorKind::NotFound => {
            // The caller creates the fallback only once the store is locked.
            return Ok(resolved);
        }
        _ => return Err(invalid),
    }
    verify_private(path).map_err(|_| invalid)?;
    check_contents(path, true).map_err(|_| invalid)?;
    Ok(resolved)
}

fn check_contents(path: &Path, outer: bool) -> io::Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        let entry = entry.path();
        if outer && name == TAKEN_BACK {
            let meta = fs::symlink_metadata(&entry)?;
            if !meta.is_dir() || is_link(&meta) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            verify_private(&entry).map_err(|_| io::ErrorKind::InvalidInput)?;
            check_contents(&entry, false)?;
        } else if !(matches!(name, MARKER | STAGED) || STORE_FILES.contains(&name))
            || regular(&entry)?.is_none()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    Ok(())
}

pub(super) fn from_document(folder: &Path, path: &str) -> Result<PathBuf, Refusal> {
    let invalid = Refusal::FolderUnreadable;
    if Path::new(path).is_absolute() {
        return Ok(path.into());
    }
    let mut resolved = folder.to_owned();
    for name in path.split('/') {
        if name.is_empty()
            || name.contains(['\\', ':', '\0'])
            || name.ends_with(['.', ' '])
            || !matches!(
                Path::new(name).components().next(),
                Some(Component::Normal(_))
            )
        {
            return Err(invalid);
        }
        resolved.push(name);
        match fs::symlink_metadata(&resolved) {
            Ok(meta) if meta.is_dir() && !is_link(&meta) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => return Err(invalid),
        }
    }
    Ok(resolved)
}

/// Resolve also a path whose last directories do not exist yet.
pub(super) fn resolve(path: &Path) -> io::Result<PathBuf> {
    match path.canonicalize() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .ok_or(error)?;
            let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
            Ok(resolve(parent)?.join(name))
        }
        result => result,
    }
}

pub(super) fn read(folder: &Path) -> Result<Option<Undo>, Refusal> {
    let marker = folder.join(MARKER);
    let Some(_) = regular(&marker).map_err(|_| Refusal::HereUnreadable)? else {
        return Ok(None);
    };
    let bytes = fs::read(marker).map_err(|_| Refusal::HereUnreadable)?;
    let undo: Undo = serde_json::from_slice(&bytes).map_err(|_| Refusal::HereUnreadable)?;
    for (name, size) in &undo.files {
        if !STORE_FILES.contains(&name.as_str())
            || !regular(&folder.join(name))
                .is_ok_and(|meta| meta.is_some_and(|meta| meta.len() == *size))
        {
            return Err(Refusal::HereUnreadable);
        }
    }
    Ok(Some(undo))
}

pub(super) fn bytes(live_dir: &Path) -> io::Result<u64> {
    STORE_FILES.iter().try_fold(0u64, |total, name| {
        Ok(total.saturating_add(regular(&live_dir.join(name))?.map_or(0, |meta| meta.len())))
    })
}

pub(super) fn save(folder: &Path, live_dir: &Path) -> Result<Option<u64>, Refusal> {
    save_with(folder, live_dir, copy, || Ok(()))
}

pub(super) fn taken_back_exists(folder: &Path) -> io::Result<bool> {
    let taken_back = folder.join(TAKEN_BACK);
    match fs::symlink_metadata(taken_back) {
        Ok(meta) if meta.is_dir() && !is_link(&meta) => Ok(true),
        Ok(_) => Err(io::ErrorKind::InvalidInput.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn fallback(handoff: &Path) -> Result<PathBuf, Refusal> {
    for n in 1u64.. {
        let candidate = handoff.join(if n == 1 {
            "undo-cingulate".to_owned()
        } else {
            format!("undo-cingulate-{n}")
        });
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.is_dir() && !is_link(&meta) => {
                if !taken_back_exists(&candidate).map_err(|_| Refusal::FolderUnreadable)? {
                    return Ok(candidate);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            _ => return Err(Refusal::FolderUnreadable),
        }
    }
    unreachable!("cannot exhaust undo folder names")
}

fn save_with(
    folder: &Path,
    live_dir: &Path,
    copy: impl Fn(&Path, &Path) -> io::Result<u64>,
    before_marker: impl FnOnce() -> io::Result<()>,
) -> Result<Option<u64>, Refusal> {
    if read(folder)?.is_some() {
        // A previous attempt can see the rename before it finishes syncing the directory.
        sync_dir(folder).map_err(Refusal::io)?;
        return Ok(None);
    }
    create_private_dir(folder).map_err(Refusal::io)?;
    sync_dir(folder.parent().ok_or(Refusal::FolderUnreadable)?).map_err(Refusal::io)?;
    save_files(folder, live_dir, copy, before_marker)
        .map(Some)
        .map_err(Refusal::io)
}

fn save_files(
    folder: &Path,
    live_dir: &Path,
    copy: impl Fn(&Path, &Path) -> io::Result<u64>,
    before_marker: impl FnOnce() -> io::Result<()>,
) -> io::Result<u64> {
    let mut files = BTreeMap::new();
    for name in STORE_FILES {
        let dest = folder.join(name);
        remove(&dest)?;
        let source = live_dir.join(name);
        if regular(&source)?.is_some() {
            files.insert(name.to_owned(), copy(&source, &dest)?);
        }
    }
    sync_dir(folder)?;
    let bytes = files
        .values()
        .fold(0u64, |total, size| total.saturating_add(*size));
    // The marker is the only promise that it is safe to change the live store.
    let staged = folder.join(STAGED);
    remove(&staged)?;
    let marker = create_private_file(&staged)?;
    serde_json::to_writer(&marker, &Undo { files })?;
    marker.sync_all()?;
    drop(marker);
    before_marker()?;
    durable_replace(&staged, &folder.join(MARKER))?;
    Ok(bytes)
}

pub(super) fn finished(folder: &Path) -> Result<bool, Refusal> {
    if read(&folder.join(TAKEN_BACK))?.is_none() {
        return Ok(false);
    }
    // A previous attempt may have removed the old marker just before being cut off.
    sync_dir(folder).map_err(Refusal::io)?;
    Ok(true)
}

pub(super) fn put_back(undo: &Undo, folder: &Path, live_dir: &Path) -> Result<(), Refusal> {
    put_back_with(undo, folder, live_dir, copy, |_| Ok(()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UndoStep {
    Begin,
    BeforeMarker,
    AfterMarker,
    BeforeFinishing,
    AfterFinishing,
}

fn put_back_with(
    undo: &Undo,
    folder: &Path,
    live_dir: &Path,
    copy: impl Fn(&Path, &Path) -> io::Result<u64>,
    step: impl Fn(UndoStep) -> io::Result<()>,
) -> Result<(), Refusal> {
    let taken_back = folder.join(TAKEN_BACK);
    let existed = taken_back_exists(folder).map_err(Refusal::io)?;
    step(UndoStep::Begin).map_err(Refusal::io)?;
    let saved = save_with(&taken_back, live_dir, &copy, || {
        step(UndoStep::BeforeMarker)
    });
    if saved == Err(Refusal::NoRoom) && !existed {
        // The live files have not changed. Clean up a new, incomplete copy if possible.
        let _ = fs::remove_dir_all(&taken_back);
    }
    saved?;
    step(UndoStep::AfterMarker).map_err(Refusal::io)?;
    clear(live_dir).map_err(Refusal::io)?;
    for name in STORE_FILES.iter().rev() {
        if undo.files.contains_key(*name) {
            if *name == DATABASE {
                sync_dir(live_dir).map_err(Refusal::io)?;
            }
            copy(&folder.join(name), &live_dir.join(name)).map_err(Refusal::io)?;
        }
    }
    sync_dir(live_dir).map_err(Refusal::io)?;
    step(UndoStep::BeforeFinishing).map_err(Refusal::io)?;
    remove(&folder.join(MARKER)).map_err(Refusal::io)?;
    step(UndoStep::AfterFinishing).map_err(Refusal::io)?;
    sync_dir(folder).map_err(Refusal::io)
}

/// Remove the store's files. The copy in the undo folder has to be complete.
pub(super) fn clear(live_dir: &Path) -> io::Result<()> {
    // Check every one of them before removing any.
    bytes(live_dir)?;
    for name in STORE_FILES {
        remove(&live_dir.join(name))?;
        if name == DATABASE {
            sync_dir(live_dir)?;
        }
    }
    sync_dir(live_dir)
}

pub(super) fn regular(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && !is_link(&meta) => Ok(Some(meta)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn copy(source: &Path, dest: &Path) -> io::Result<u64> {
    let mut source = File::open(source)?;
    let mut dest = create_private_file(dest)?;
    let bytes = io::copy(&mut source, &mut dest)?;
    dest.sync_all()?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Stores {
        _tmp: tempfile::TempDir,
        live: super::super::Live,
        undo: PathBuf,
    }

    impl Stores {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let live = super::super::Live::at(Some(&tmp.path().join("data"))).unwrap();
            let undo = tmp.path().join("undo");
            create_private_dir(live.dir()).unwrap();
            for name in STORE_FILES {
                fs::write(live.dir().join(name), format!("old {name}")).unwrap();
            }
            save(&undo, live.dir()).unwrap();
            for name in STORE_FILES {
                fs::write(live.dir().join(name), format!("present {name}")).unwrap();
            }
            Self {
                _tmp: tmp,
                live,
                undo,
            }
        }
    }

    fn assert_files(folder: &Path, expect: &str) {
        for name in STORE_FILES {
            assert_eq!(
                fs::read(folder.join(name)).unwrap(),
                format!("{expect} {name}").as_bytes()
            );
        }
    }

    #[test]
    fn interrupted_undo_can_resume_without_losing_or_mixing_files() {
        #[derive(Debug, Copy, Clone, PartialEq, Eq)]
        enum Stop {
            Step(UndoStep),
            AfterFirstCopy,
            BeforeTheDatabaseIsBack,
        }
        use Stop::*;
        for stop in [
            Step(UndoStep::Begin),
            AfterFirstCopy,
            Step(UndoStep::BeforeMarker),
            Step(UndoStep::AfterMarker),
            BeforeTheDatabaseIsBack,
            Step(UndoStep::BeforeFinishing),
            Step(UndoStep::AfterFinishing),
        ] {
            let Stores { _tmp, live, undo } = Stores::new();
            let taken = undo.join(TAKEN_BACK);
            let old = read(&undo).unwrap().unwrap();
            let result = put_back_with(
                &old,
                &undo,
                live.dir(),
                |from, to| {
                    if stop == BeforeTheDatabaseIsBack && *to == live.dir().join(DATABASE) {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    let bytes = copy(from, to)?;
                    if stop == AfterFirstCopy && *to == taken.join(DATABASE) {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    Ok(bytes)
                },
                |step| {
                    if stop == Step(step) {
                        Err(io::ErrorKind::Interrupted.into())
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(result, Err(Refusal::HereUnreadable), "{stop:?}");
            match stop {
                Step(UndoStep::Begin | UndoStep::BeforeMarker) | AfterFirstCopy => {
                    assert_files(live.dir(), "present");
                    assert!(!taken.join(MARKER).exists(), "{stop:?}");
                }
                _ => {
                    assert!(read(&taken).unwrap().is_some(), "{stop:?}");
                    assert_files(&taken, "present");
                }
            }
            if stop == BeforeTheDatabaseIsBack {
                assert_eq!(
                    fs::read(live.dir().join("store.db-wal")).unwrap(),
                    b"old store.db-wal"
                );
                assert!(!live.dir().join(DATABASE).exists());
            }
            assert_eq!(
                super::super::put_back(&undo, &live)
                    .unwrap()
                    .result
                    .as_str(),
                "undone",
                "{stop:?}"
            );
            assert_files(live.dir(), "old");
            assert_files(&taken, "present");
            assert!(!undo.join(MARKER).exists());
        }
    }

    #[test]
    fn full_disk_during_taken_back_copy_leaves_live_files_and_old_copy_intact() {
        let Stores { _tmp, live, undo } = Stores::new();
        let taken = undo.join(TAKEN_BACK);
        let old = read(&undo).unwrap().unwrap();
        let result = put_back_with(
            &old,
            &undo,
            live.dir(),
            |source, dest| {
                if source.ends_with("store.db-wal") {
                    assert!(taken.join("store.db").exists());
                    Err(io::ErrorKind::StorageFull.into())
                } else {
                    copy(source, dest)
                }
            },
            |_| Ok(()),
        );
        assert_eq!(result, Err(Refusal::NoRoom));
        assert!(!taken.exists());
        assert!(read(&undo).unwrap().is_some());
        assert_files(&undo, "old");
        assert_files(live.dir(), "present");
    }

    #[test]
    fn full_disk_during_copy_refuses_and_leaves_no_undo_marker() {
        let tmp = tempfile::tempdir().unwrap();
        let live = tmp.path().join("here");
        let undo = tmp.path().join("undo");
        create_private_dir(&live).unwrap();
        fs::write(live.join("store.db"), "database").unwrap();
        fs::write(live.join("store.db-wal"), "write-ahead log").unwrap();
        let refusal = save_with(
            &undo,
            &live,
            |source, dest| {
                if source.ends_with("store.db-wal") {
                    Err(io::ErrorKind::StorageFull.into())
                } else {
                    copy(source, dest)
                }
            },
            || Ok(()),
        );
        assert!(matches!(refusal, Err(Refusal::NoRoom)));
        assert_eq!(
            fs::read_to_string(undo.join("store.db")).unwrap(),
            "database"
        );
        assert!(read(&undo).unwrap().is_none());
        assert_eq!(
            fs::read_to_string(live.join("store.db-wal")).unwrap(),
            "write-ahead log"
        );
    }
}
