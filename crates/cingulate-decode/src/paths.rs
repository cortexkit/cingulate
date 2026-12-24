//! Absolute paths as the computer that files them writes them.
//!
//! Only the text decides, never the system this code runs on: a card filed on a
//! Windows computer is read on a phone or another computer, and has to pass and
//! look the same there. No path is changed, so a person reads what was filed.

/// Whether `path` starts at `/`, a drive or a network share, without NUL.
///
/// A Windows path must also be free of everything that makes Windows open
/// another place than the one the card shows: `.` and `..`, device names
/// (`\\?\`, `\\.\`) and a colon that names a stream inside the file.
pub fn is_absolute(path: &str) -> bool {
    !path.contains('\0') && (path.starts_with('/') || WindowsPath::parse(path).is_some())
}

/// Whether two absolute paths name one place. Windows ignores case.
pub fn same_place(a: &str, b: &str) -> bool {
    if WindowsPath::parse(a).is_some() && WindowsPath::parse(b).is_some() {
        same_part(a, b)
    } else {
        a == b
    }
}

/// The deepest folder that holds every one of these Windows paths, spelled as in
/// the first one. `None` if there is none, or if one isn't a Windows path.
pub fn common_windows_folder(paths: &[String]) -> Option<String> {
    let paths: Vec<_> = paths
        .iter()
        .map(|path| WindowsPath::parse(path))
        .collect::<Option<_>>()?;
    let (first, others) = paths.split_first()?;
    // The first path's own last part is a file or folder, not what holds it.
    let mut depth = first.parts.len().checked_sub(1)?;
    for other in others {
        if !same_part(first.root, other.root) {
            return None;
        }
        depth = first.parts[..depth]
            .iter()
            .zip(&other.parts)
            .take_while(|(a, b)| same_part(a, b))
            .count();
    }
    let mut folder = first.root.to_owned();
    for part in &first.parts[..depth] {
        if !folder.ends_with('\\') {
            folder.push('\\');
        }
        folder.push_str(part);
    }
    Some(folder)
}

/// The folder that a permission's pattern covers with everything in it:
/// `<folder>/**`, or `<folder>\**` for a Windows folder. `None` for any other
/// pattern, also one that mixes both forms: cards show such a pattern as filed.
pub fn covered_folder(pattern: &str) -> Option<&str> {
    let windows = matches!(
        pattern.as_bytes(),
        [b'A'..=b'Z' | b'a'..=b'z', b':', b'\\', ..] | [b'\\', b'\\', ..]
    );
    if !windows {
        // Without its slash the whole disk, `/`, is no path either.
        return pattern
            .strip_suffix("/**")
            .map(|folder| if folder.is_empty() { "/" } else { folder });
    }
    let folder = pattern.strip_suffix(r"\**")?;
    // Without its backslash a whole drive, `C:\`, is no path.
    [folder, &pattern[..=folder.len()]]
        .into_iter()
        .find(|folder| WindowsPath::parse(folder).is_some())
}

/// Whether one part of a path names something in the folder before it.
pub(crate) fn is_plain_part(part: &str) -> bool {
    !matches!(part, "" | "." | "..")
}

fn same_part(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

struct WindowsPath<'a> {
    /// `C:\` or `\\server\share`.
    root: &'a str,
    parts: Vec<&'a str>,
}

impl<'a> WindowsPath<'a> {
    fn parse(path: &'a str) -> Option<Self> {
        let (root, rest) = match path.as_bytes() {
            [b'A'..=b'Z', b':', b'\\', ..] => {
                let (root, rest) = path.split_at(3);
                // A drive is the one path that may end in a backslash.
                (root, (!rest.is_empty()).then_some(rest))
            }
            [b'\\', b'\\', ..] => {
                let mut parts = path[2..].splitn(3, '\\');
                let (server, share) = (parts.next()?, parts.next()?);
                // `\\?\` turns off Windows' own checks of the rest. `\\.\`, the
                // other device form, is no plain part.
                if server == "?" || !is_plain_part(server) || !is_plain_part(share) {
                    return None;
                }
                (&path[..2 + server.len() + 1 + share.len()], parts.next())
            }
            _ => return None,
        };
        let parts: Vec<_> = rest.map_or_else(Vec::new, |rest| rest.split('\\').collect());
        let drive = root.ends_with(":\\");
        let foreign = |text: &str| text.contains(['/', ':', '\0']);
        if (!drive && foreign(root))
            || parts
                .iter()
                .any(|part| !is_plain_part(part) || foreign(part))
        {
            return None;
        }
        Some(Self { root, parts })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_common_windows_folder_goes_by_whole_parts_and_ignores_case() {
        for (paths, folder) in [
            (
                &[r"C:\Users\zoe\a.txt", r"C:\Users\zoe\b.txt"][..],
                Some(r"C:\Users\zoe"),
            ),
            (
                &[r"C:\Users\zoe\a.txt", r"C:\users\ZOE\sub\b.txt"],
                Some(r"C:\Users\zoe"),
            ),
            (&[r"C:\abc\a.txt", r"C:\abd\a.txt"], Some(r"C:\")),
            (&[r"C:\a\b\c.txt", r"C:\a"], Some(r"C:\a")),
            (
                &[r"\\server\share\folder\a.txt", r"\\server\share\b.txt"],
                Some(r"\\server\share"),
            ),
            (&[r"\\server\share\a.txt", r"\\server\other\a.txt"], None),
            (&[r"C:\a.txt", r"D:\a.txt"], None),
            (&[r"C:\", r"C:\a.txt"], None),
            (&[r"C:\a\b.txt", "/a/b.txt"], None),
            (&["/a/b.txt", "/a/c.txt"], None),
        ] {
            let paths: Vec<_> = paths.iter().map(|path| (*path).to_owned()).collect();
            assert_eq!(
                common_windows_folder(&paths).as_deref(),
                folder,
                "{paths:?}"
            );
        }
    }

    #[test]
    fn a_covered_folder_is_named_in_one_form_only() {
        for (pattern, folder) in [
            ("/work/app/**", Some("/work/app")),
            ("/**", Some("/")),
            ("src/**", Some("src")),
            (r"/work/a\b/**", Some(r"/work/a\b")),
            (r"C:\Users\zoe\garden\**", Some(r"C:\Users\zoe\garden")),
            (r"C:\**", Some(r"C:\")),
            (r"\\server\share\**", Some(r"\\server\share")),
            (r"C:\Users\zoe/**", None),
            (r"C:\Users/zoe\**", None),
            (r"\\server\share/**", None),
            (r"C:\Users\..\**", None),
            (r"C:\Users\\**", None),
            (r"c:\Users\**", None),
            (r"\\server\**", None),
            (r"C:\Users\zoe**", None),
            (r"C:\Users\*.txt", None),
            ("/work/*.rs", None),
            ("**", None),
        ] {
            assert_eq!(covered_folder(pattern), folder, "{pattern}");
        }
    }

    #[test]
    fn only_windows_paths_ignore_case() {
        assert!(same_place(r"C:\Src\App", r"C:\src\app"));
        assert!(same_place(r"\\Server\share\a", r"\\server\SHARE\a"));
        assert!(!same_place(r"C:\src\app", r"D:\src\app"));
        assert!(!same_place("/src/App", "/src/app"));
        assert!(same_place("/src/app", "/src/app"));
    }
}
