use std::{
    collections::BTreeSet,
    collections::HashSet,
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    process::ExitCode,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::doctor::is_link;

const LINE_BYTES: usize = 64 * 1024;

pub(super) enum Call {
    Here,
    Check(PathBuf),
    Place { folder: PathBuf, replace: bool },
    Undo(PathBuf),
}

pub(super) fn parse(args: &[OsString]) -> Option<(Call, Option<&OsString>)> {
    let is_folder = |arg: &OsString| !arg.is_empty() && !arg.to_string_lossy().starts_with('-');
    let (json, args) = args.split_last()?;
    if json != "--json" {
        return None;
    }
    let (first, rest) = args.split_first()?;
    let (mut call, rest) = if first == "--here" {
        (Call::Here, rest)
    } else if first == "--undo" {
        let (folder, rest) = rest.split_first()?;
        (Call::Undo(is_folder(folder).then(|| folder.into())?), rest)
    } else if let Some((_, rest)) = rest.split_first().filter(|(flag, _)| *flag == "--check") {
        (Call::Check(is_folder(first).then(|| first.into())?), rest)
    } else {
        let folder = is_folder(first).then(|| first.into())?;
        let replace = false;
        (Call::Place { folder, replace }, rest)
    };
    let (run, rest) = match rest {
        [flag, id, rest @ ..] if flag == "--run" && is_folder(id) => (Some(id), rest),
        _ => (None, rest),
    };
    match (rest, &mut call) {
        ([], _) => {}
        ([flag], Call::Place { replace, .. }) if flag == "--replace" => *replace = true,
        _ => return None,
    }
    Some((call, run))
}

#[derive(Deserialize)]
struct Description {
    format: String,
    module: String,
    #[serde(rename = "run")]
    _run: String,
    #[serde(rename = "made_at_ms")]
    _made_at_ms: i64,
    computer: Computer,
    this_computer: bool,
    entries: Vec<Entry>,
    undo: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct Computer {
    pub machine_id: String,
    pub name: Option<String>,
}

#[derive(Deserialize)]
struct Entry {
    id: String,
    path: String,
    read_at_ms: i64,
    #[serde(default, deserialize_with = "read_digest")]
    digest: Option<String>,
}

fn read_digest<'de, D: serde::Deserializer<'de>>(source: D) -> Result<Option<String>, D::Error> {
    let digest = String::deserialize(source)?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(serde::de::Error::custom("invalid digest"));
    }
    Ok(Some(digest))
}

pub(super) struct Handoff {
    pub entry: PathBuf,
    pub read_at_ms: i64,
    pub this_computer: bool,
    pub computer: Computer,
    pub undo: Option<PathBuf>,
}

pub(super) fn read(folder: &Path, module: &str, id: &str) -> Result<Handoff, Refusal> {
    const LIMIT: u64 = 1024 * 1024;
    let invalid = Refusal::FolderUnreadable;
    let file = folder.join("restore.json");
    if !fs::symlink_metadata(&file).is_ok_and(|meta| meta.is_file() && !is_link(&meta)) {
        return Err(invalid);
    }
    let mut bytes = Vec::new();
    fs::File::open(file)
        .and_then(|file| file.take(LIMIT + 1).read_to_end(&mut bytes))
        .map_err(|_| invalid)?;
    if bytes.len() as u64 > LIMIT {
        return Err(invalid);
    }
    let description: Description = serde_json::from_slice(&bytes).map_err(|_| invalid)?;
    if description.format != "engram-restore/v1"
        || description.computer.machine_id.is_empty()
        || description.entries.len() > 4096
    {
        return Err(invalid);
    }
    if description.module != module {
        return Err(Refusal::OtherModule);
    }
    let mut ids = HashSet::new();
    let mut paths = BTreeSet::new();
    let mut digests = Vec::new();
    let mut selected = None;
    for entry in &description.entries {
        let path = inside(folder, &entry.path).ok_or(invalid)?;
        let meta = fs::symlink_metadata(&path).map_err(|_| invalid)?;
        if !meta.is_dir() || is_link(&meta) {
            return Err(invalid);
        }
        // Case aliases can refer to the same entry on a case-insensitive disk.
        let path = path.canonicalize().map_err(|_| invalid)?;
        if !path.starts_with(folder) {
            return Err(invalid);
        }
        if !ids.insert(&entry.id) || !paths.insert(path.clone()) {
            return Err(invalid);
        }
        if let Some(expected) = &entry.digest {
            digests.push((path.clone(), expected));
        }
        if entry.id == id {
            selected = Some((path, entry.read_at_ms));
        }
    }
    if paths
        .iter()
        .zip(paths.iter().skip(1))
        .any(|(a, b)| b.starts_with(a))
    {
        return Err(invalid);
    }
    for (path, expected) in digests {
        if digest(&path).map_err(|_| invalid)? != *expected {
            return Err(invalid);
        }
    }
    let (entry, read_at_ms) = selected.ok_or(invalid)?;
    let undo = description
        .undo
        .as_deref()
        .map(|path| {
            if Path::new(path).is_absolute() {
                Ok(PathBuf::from(path))
            } else {
                inside(folder, path).ok_or(invalid)
            }
        })
        .transpose()?;
    Ok(Handoff {
        entry,
        read_at_ms,
        this_computer: description.this_computer,
        computer: description.computer,
        undo,
    })
}

fn digest(root: &Path) -> io::Result<String> {
    let mut dirs = vec![root.to_owned()];
    let mut files = BTreeSet::new();
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            let meta = fs::symlink_metadata(&path)?;
            if is_link(&meta) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            if meta.is_dir() {
                dirs.push(path);
            } else if meta.is_file() {
                let relative = path.strip_prefix(root).expect("entry is inside its root");
                let name = relative.to_str().ok_or(io::ErrorKind::InvalidInput)?;
                #[cfg(windows)]
                let name = name.replace('\\', "/");
                if name.contains(['\n', '\r']) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                files.insert((name.to_owned(), path));
            } else {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }
    }
    let mut tree = Sha256::new();
    for (name, path) in files {
        let mut file = fs::File::open(path)?;
        let mut hash = Sha256::new();
        io::copy(&mut file, &mut hash)?;
        tree.update(format!("{:x}  {name}\n", hash.finalize()));
    }
    Ok(format!("{:x}", tree.finalize()))
}

fn inside(folder: &Path, relative: &str) -> Option<PathBuf> {
    let mut path = folder.to_owned();
    for name in relative.split('/') {
        // The handoff can move between systems; even on Unix these are not
        // portable names. Windows also strips trailing dots and spaces.
        if name.is_empty()
            || name.contains(['\\', ':', '\0'])
            || name.ends_with(['.', ' '])
            || !matches!(
                Path::new(name).components().next(),
                Some(Component::Normal(_))
            )
        {
            return None;
        }
        path.push(name);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() && !is_link(&meta) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => return None,
        }
    }
    Some(path)
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Refusal {
    InUse,
    OtherModule,
    FolderUnreadable,
    UpdateRequired,
    NoRoom,
    NoDestination,
    WouldDelete,
    HereUnreadable,
    RunUnknown,
}

impl Refusal {
    pub fn io(error: io::Error) -> Self {
        if matches!(
            error.kind(),
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
        ) {
            Self::NoRoom
        } else {
            Self::HereUnreadable
        }
    }

    fn sentence(self) -> &'static str {
        match self {
            Self::InUse => "Stop the module before bringing back its data.",
            Self::OtherModule => "The backup folder is for another module.",
            Self::FolderUnreadable => "The backup folder could not be read.",
            Self::UpdateRequired => "Update CortexKit first.",
            Self::NoRoom => "There is not enough room on the disk.",
            Self::NoDestination => "The data folder on this computer could not be found.",
            Self::WouldDelete => {
                "The data on this computer can't be read. The backup would take its place."
            }
            Self::HereUnreadable => "The data on this computer could not be read.",
            Self::RunUnknown => "The service has not confirmed this restore run.",
        }
    }
}

#[derive(Serialize)]
pub(super) struct Count {
    pub what: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
}

impl Count {
    pub fn new(what: &'static str, count: u64) -> Self {
        let count = Some(count);
        Self { what, count }
    }

    /// The row for a store that is here and can't be read. The person agrees to that
    /// in words, so it has no number.
    pub fn unreadable() -> Self {
        let what = "unreadable";
        Self { what, count: None }
    }
}

#[derive(Serialize)]
pub(super) struct Answer<'a> {
    pub result: &'static str,
    pub code: &'static str,
    pub sentence: String,
    pub comes_back: Vec<Count>,
    pub here_now: Vec<Count>,
    pub needs_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undo: Option<&'a str>,
}

#[derive(Serialize)]
struct Refused<'a> {
    result: &'static str,
    code: Refusal,
    sentence: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    here_now: Vec<Count>,
}

#[derive(Serialize)]
pub(super) struct Progress {
    pub progress: Work,
}

#[derive(Serialize)]
pub(super) struct Work {
    pub done: u64,
    pub total: u64,
    pub what: &'static str,
}

pub(super) fn answer(result: Result<Answer<'_>, Refusal>) -> ExitCode {
    match result {
        Ok(answer) if write_line(&answer).is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(code) => refuse(code, code.sentence(), 1),
    }
}

pub(super) fn wrong_call() -> ExitCode {
    eprintln!("Use restore --here [--run <id>] --json, restore <folder> [--check] [--run <id>] --json, restore <folder> --replace --json, or restore --undo <undo folder> [--run <id>] --json.");
    ExitCode::from(2)
}

fn refuse(code: Refusal, sentence: &str, status: u8) -> ExitCode {
    let _ = write_line(&Refused {
        result: "refused",
        code,
        sentence,
        // Nothing else is ever lost here.
        here_now: match code {
            Refusal::WouldDelete => vec![Count::unreadable()],
            _ => Vec::new(),
        },
    });
    ExitCode::from(status)
}

pub(super) fn write_line(value: &impl Serialize) -> io::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    if line.len() >= LINE_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    line.push(b'\n');
    let mut stdout = io::stdout().lock();
    stdout.write_all(&line)?;
    stdout.flush()
}

pub(super) fn undo_text(path: &Path) -> Result<&str, Refusal> {
    let path = path.to_str().ok_or(Refusal::FolderUnreadable)?;
    // Leave room for the rest of the answer even if the path needs JSON escapes.
    if serde_json::to_vec(path).map_or(true, |encoded| encoded.len() > LINE_BYTES - 1024) {
        return Err(Refusal::FolderUnreadable);
    }
    Ok(path)
}
