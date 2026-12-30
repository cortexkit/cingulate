use std::borrow::Cow;

use cingulate_decode::paths::{covered_folder, is_absolute};
use cingulate_grant::paths::{is_plain_part, WindowsPath};

use super::{AccessRecord, AccessRequest};

/// A longer path is shortened on a button, and the row "Covers" shows it whole.
pub(super) const LONGEST_ON_BUTTON: usize = 48;

/// A tool's legacy pattern can be a glob or a relative path, not a folder.
pub(super) fn absolute_covered_folder(pattern: &str) -> Option<&str> {
    covered_folder(pattern).filter(|folder| is_absolute(folder))
}

/// A path that goes up again can leave the home folder, so it's shown whole.
fn under_home<'a>(path: &'a str, home: &str) -> Option<&'a str> {
    let tail = path.strip_prefix(home)?.strip_prefix('/')?;
    (!tail.is_empty() && !tail.split('/').any(|part| part == "..")).then_some(tail)
}

impl AccessRecord {
    pub(super) fn filing_home(
        request: &AccessRequest,
        scopes: &[String],
        home: Option<&str>,
    ) -> Option<String> {
        let home = home?.trim_end_matches('/');
        if !home.starts_with('/') || !is_absolute(home) {
            return None;
        }
        let inside = |path| under_home(path, home).is_some();
        let used = match request {
            AccessRequest::ToolPermission { paths, pattern, .. } => {
                paths.iter().any(|path| inside(path))
                    || absolute_covered_folder(pattern).is_some_and(inside)
            }
            AccessRequest::MacosPermission { folder, .. } => folder.split('\n').any(inside),
        };
        (used
            || scopes
                .iter()
                .filter_map(|scope| absolute_covered_folder(scope))
                .any(inside))
        .then(|| home.to_owned())
    }

    pub(crate) fn display_path<'a>(&self, path: &'a str) -> Cow<'a, str> {
        match self.home.as_deref().and_then(|home| under_home(path, home)) {
            Some(tail) => format!("~/{tail}").into(),
            None => path.into(),
        }
    }
}

impl AccessRecord {
    /// A macOS card can name several folders, one per line.
    pub(crate) fn display_folders(&self, folders: &str) -> String {
        let folders: Vec<_> = folders.split('\n').map(|f| self.display_path(f)).collect();
        folders.join("\n")
    }
}

/// A root has no parent and has to stand on its own in the sentence. So does a path that
/// ends in `..`, because that names nothing by itself.
pub(super) fn parent_and_name(path: &str) -> Option<(&str, &str)> {
    if path.starts_with('/') {
        let (parent, name) = path.trim_end_matches('/').rsplit_once('/')?;
        let parent = if parent.is_empty() { "/" } else { parent };
        return is_plain_part(name).then_some((parent, name));
    }
    let windows = WindowsPath::parse(path)?;
    let name = *windows.parts().last()?;
    let parent_len = (path.len() - name.len() - 1).max(windows.root().len());
    Some((&path[..parent_len], name))
}

pub(super) fn button_path(path: Cow<'_, str>) -> Cow<'_, str> {
    if path.chars().count() <= LONGEST_ON_BUTTON {
        return path;
    }
    let (parent, last) = if path.starts_with("~/") {
        path.trim_end_matches('/').rsplit_once('/').unwrap()
    } else if let Some((parent, name)) = parent_and_name(&path) {
        (parent, name)
    } else {
        return shortened(&path).into();
    };
    let last = shortened(last);
    let label = if let Some(tail) = parent.strip_prefix("~/") {
        let first = first_button_part(tail, '/');
        format!("~/{first}/{last}")
    } else if parent == "~" {
        format!("~/{last}")
    } else if path.starts_with('/') {
        if parent == "/" {
            format!("/{last}")
        } else {
            let first = first_button_part(&parent[1..], '/');
            format!("/{first}/{last}")
        }
    } else {
        let windows = WindowsPath::parse(parent).expect("parent of a Windows path");
        let root = windows.root().trim_end_matches('\\');
        match windows.parts().first() {
            Some(first) if windows.parts().len() > 1 => format!(r"{root}\{first}\…\{last}"),
            Some(first) => format!(r"{root}\{first}\{last}"),
            None => format!(r"{root}\{last}"),
        }
    };
    if label == path {
        shortened(&path).into()
    } else {
        label.into()
    }
}

fn first_button_part(parent: &str, separator: char) -> Cow<'_, str> {
    match parent.split_once(separator) {
        Some((first, _)) => format!("{first}{separator}…").into(),
        None => parent.into(),
    }
}

/// A long name loses its middle, because names often differ only at their end.
fn shortened(text: &str) -> String {
    const MAX_CHARS: usize = 40;
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= MAX_CHARS {
        return text.to_owned();
    }
    let kept = MAX_CHARS / 2;
    let start: String = chars[..kept - 1].iter().collect();
    let end: String = chars[chars.len() - kept..].iter().collect();
    format!("{start}…{end}")
}
