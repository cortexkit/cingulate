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

use super::handoff::Refusal;
use crate::doctor::is_link;

pub(super) const STORE_FILES: [&str; 4] = [
    "store.db",
    "store.db-wal",
    "store.db-shm",
    "store.db-journal",
];
const MARKER: &str = "undo.json";
const STAGED: &str = "undo.json.new";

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
    for entry in fs::read_dir(path).map_err(|_| invalid)? {
        let entry = entry.map_err(|_| invalid)?;
        let name = entry.file_name();
        if !matches!(name.to_str(), Some(MARKER | STAGED))
            && !STORE_FILES.iter().any(|known| name == *known)
        {
            return Err(invalid);
        }
        if !regular(&entry.path()).is_ok_and(|meta| meta.is_some()) {
            return Err(invalid);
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
    save_with(folder, live_dir, copy)
}

fn save_with(
    folder: &Path,
    live_dir: &Path,
    copy: impl Fn(&Path, &Path) -> io::Result<u64>,
) -> Result<Option<u64>, Refusal> {
    if read(folder)?.is_some() {
        return Ok(None);
    }
    create_private_dir(folder).map_err(Refusal::io)?;
    sync_dir(folder.parent().ok_or(Refusal::FolderUnreadable)?).map_err(Refusal::io)?;
    save_files(folder, live_dir, copy)
        .map(Some)
        .map_err(Refusal::io)
}

fn save_files(
    folder: &Path,
    live_dir: &Path,
    copy: impl Fn(&Path, &Path) -> io::Result<u64>,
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
    let staged = folder.join(STAGED);
    remove(&staged)?;
    let bytes = files
        .values()
        .fold(0u64, |total, size| total.saturating_add(*size));
    let marker = create_private_file(&staged)?;
    serde_json::to_writer(&marker, &Undo { files })?;
    marker.sync_all()?;
    drop(marker);
    // The marker is the only promise that it is safe to change the live store.
    durable_replace(&staged, &folder.join(MARKER))?;
    Ok(bytes)
}

pub(super) fn put_back(undo: &Undo, folder: &Path, live_dir: &Path) -> io::Result<()> {
    clear(live_dir)?;
    for name in undo.files.keys() {
        copy(&folder.join(name), &live_dir.join(name))?;
    }
    sync_dir(live_dir)
}

/// Remove the store's files. The copy in the undo folder has to be complete.
pub(super) fn clear(live_dir: &Path) -> io::Result<()> {
    // Check every one of them before removing any.
    bytes(live_dir)?;
    for name in STORE_FILES {
        remove(&live_dir.join(name))?;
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

    #[test]
    fn full_disk_during_copy_refuses_and_leaves_no_undo_marker() {
        let tmp = tempfile::tempdir().unwrap();
        let live = tmp.path().join("here");
        let undo = tmp.path().join("undo");
        create_private_dir(&live).unwrap();
        fs::write(live.join("store.db"), "database").unwrap();
        fs::write(live.join("store.db-wal"), "write-ahead log").unwrap();
        let refusal = save_with(&undo, &live, |source, dest| {
            if source.ends_with("store.db-wal") {
                Err(io::ErrorKind::StorageFull.into())
            } else {
                copy(source, dest)
            }
        });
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
