//! Absolute paths as the computer that files them writes them.
//!
//! Reading one path (`is_absolute`) and comparing two (`same_place`) live in
//! [`cingulate_grant::paths`], so signed permissions and refusals read the same
//! forms. Finding a common folder and reading a permission's folder pattern
//! stay here.

pub(crate) use cingulate_grant::paths::is_plain_part;
use cingulate_grant::paths::WindowsPath;
pub use cingulate_grant::paths::{is_absolute, same_place};

/// The deepest folder that holds every one of these Windows paths, spelled as in
/// the first one. `None` if there is none, or if one isn't a Windows path.
pub fn common_windows_folder(paths: &[String]) -> Option<String> {
    let paths: Vec<_> = paths
        .iter()
        .map(|path| WindowsPath::parse(path))
        .collect::<Option<_>>()?;
    let (first, others) = paths.split_first()?;
    // The first path's own last part is a file or folder, not what holds it.
    let mut depth = first.parts().len().checked_sub(1)?;
    for other in others {
        if !same_part(first.root(), other.root()) {
            return None;
        }
        depth = first.parts()[..depth]
            .iter()
            .zip(other.parts())
            .take_while(|(a, b)| same_part(a, b))
            .count();
    }
    let mut folder = first.root().to_owned();
    for part in &first.parts()[..depth] {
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

fn same_part(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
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
}
