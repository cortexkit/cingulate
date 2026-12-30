use cingulate_grant::paths::is_plain_part;
use serde_json::Value;

use crate::{common::lowercase_hex, program_text::shown_whole, StatementError};

/// A program that reads a saved password from its standard input.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProgramRun {
    /// Show this exact path as the program to run.
    pub path: String,
    /// If present, show this resolved path just below `path`.
    pub file: Option<String>,
    /// The digest belongs to the resolved file. It is not shown on the card.
    pub sha256: String,
    /// Arguments in order. For display, use [`Self::argument_lines`].
    pub args: Vec<String>,
}

impl ProgramRun {
    /// The last part of the command's path, for the card title.
    pub fn name(&self) -> &str {
        let (root, rest) = path_parts(&self.path);
        rest.rsplit(|ch| separator(root, ch))
            .find(|part| !part.is_empty())
            .unwrap_or(&self.path)
    }

    /// One display line per argument, in order. Never join these with spaces:
    /// that would hide the argument boundaries. An empty list means no arguments.
    ///
    /// Only a line in quotation marks contains a quotation mark or a space, so no two
    /// arguments have the same line. A backslash alone needs no quotation marks:
    /// Windows paths and search patterns stay readable.
    pub fn argument_lines(&self) -> Vec<String> {
        self.args
            .iter()
            .map(|arg| {
                if arg.is_empty() || arg.contains([' ', '"']) {
                    let mut line = String::with_capacity(arg.len() + 2);
                    line.push('"');
                    for ch in arg.chars() {
                        if matches!(ch, '"' | '\\') {
                            line.push('\\');
                        }
                        line.push(ch);
                    }
                    line.push('"');
                    line
                } else {
                    arg.clone()
                }
            })
            .collect()
    }
}

#[derive(Clone, Copy)]
enum Root {
    Posix,
    Drive,
    Share,
    Relative,
}

fn path_parts(path: &str) -> (Root, &str) {
    match path.as_bytes() {
        [b'/', ..] => (Root::Posix, &path[1..]),
        [b'A'..=b'Z' | b'a'..=b'z', b':', b'\\' | b'/', ..] => (Root::Drive, &path[3..]),
        [b'\\', b'\\', ..] => (Root::Share, &path[2..]),
        _ => (Root::Relative, path),
    }
}

fn separator(root: Root, ch: char) -> bool {
    ch == '/' || (matches!(root, Root::Drive | Root::Share) && ch == '\\')
}

fn check_path(path: &str, member: &'static str) -> Result<(), StatementError> {
    if !(1..=1024).contains(&path.len()) {
        return Err(StatementError::ProgramPathLength(member));
    }
    if !shown_whole(path) {
        return Err(StatementError::ProgramHidden(member));
    }
    let (root, rest) = path_parts(path);
    let mut parts = rest.split(|ch| separator(root, ch));
    if matches!(root, Root::Relative) {
        return Err(StatementError::ProgramPathAbsolute(member));
    }
    if parts
        .clone()
        .any(|part| !part.is_empty() && !is_plain_part(part))
    {
        return Err(StatementError::ProgramPathDotPart(member));
    }
    if matches!(root, Root::Share)
        && (!parts
            .next()
            .is_some_and(|part| !part.is_empty() && part != "?")
            || !parts.next().is_some_and(|part| !part.is_empty()))
    {
        return Err(StatementError::ProgramPathAbsolute(member));
    }
    Ok(())
}

pub(crate) fn read(value: &Value) -> Result<ProgramRun, StatementError> {
    let run = value["run"]
        .as_object()
        .ok_or(StatementError::ProgramMember("run"))?;
    if run
        .keys()
        .any(|key| !matches!(key.as_str(), "path" | "file" | "sha256" | "args"))
    {
        return Err(StatementError::ProgramMember("run"));
    }
    let path = run
        .get("path")
        .and_then(Value::as_str)
        .ok_or(StatementError::ProgramMember("run.path"))?;
    check_path(path, "run.path")?;
    let file = run
        .get("file")
        .map(|file| {
            let file = file
                .as_str()
                .ok_or(StatementError::ProgramMember("run.file"))?;
            check_path(file, "run.file")?;
            if path == file {
                return Err(StatementError::ProgramFileSamePath);
            }
            Ok(file.to_owned())
        })
        .transpose()?;
    let workdir = value["workdir"]
        .as_str()
        .ok_or(StatementError::ProgramMember("workdir"))?;
    check_path(workdir, "workdir")?;
    let sha256 = run
        .get("sha256")
        .and_then(Value::as_str)
        .filter(|sha256| lowercase_hex(sha256, 64))
        .ok_or(StatementError::ProgramSha256)?;
    let args = run
        .get("args")
        .and_then(Value::as_array)
        .ok_or(StatementError::ProgramMember("run.args"))?;
    if args.len() > 64 {
        return Err(StatementError::ProgramArgCount);
    }
    let mut bytes = 0;
    let mut arguments = Vec::with_capacity(args.len());
    for arg in args {
        let arg = arg
            .as_str()
            .ok_or(StatementError::ProgramMember("run.args"))?;
        bytes += arg.len();
        if bytes > 2048 {
            return Err(StatementError::ProgramArgBytes);
        }
        if !shown_whole(arg) {
            return Err(StatementError::ProgramHidden("run.args"));
        }
        arguments.push(arg.to_owned());
    }
    Ok(ProgramRun {
        path: path.into(),
        file,
        sha256: sha256.into(),
        args: arguments,
    })
}
