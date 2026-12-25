//! Record the git commit this binary is built from, so `--version` and the
//! module manifest's provenance can name it. On Windows, also put the name, the
//! version and the icon into the program that the system shows to people.
//!
//! Two variables reach the crate through `cargo:rustc-env`:
//!
//! - `CK_CINGULATE_BUILD_SOURCE`: `clean` or `dirty` when a commit was found,
//!   `no_git_dir` when the source is not in a git checkout (a crates.io or
//!   tarball build), and `never_derived` when git was there but gave no usable
//!   commit (git missing, or a branch with no commits yet).
//! - `CK_CINGULATE_BUILD_GIT_SHA`: the full 40-character commit, set only for
//!   `clean` and `dirty`.
//!
//! In CI, `GITHUB_SHA` names the commit and takes precedence; CI builds from a
//! fresh checkout, so it counts as clean. A build without git never fails: it
//! records the reason instead of a commit.
//!
//! Only `.git/HEAD`, the branch ref it points to, `packed-refs` and the index
//! are watched, so editing source files does not rerun this script or force a
//! rebuild. The cost is a known hole: after a clean build, an unstaged edit
//! does not rerun this script, so the next build still reports the tree as
//! clean and names the commit. Staging or committing reruns it. Release builds
//! come from clean scratch checkouts, where this cannot happen.

use std::path::{Path, PathBuf};
use std::process::Command;

use cortexkit_windows_program_info::{embed, module_name, Program};

fn main() {
    embed(&Program {
        file: "ck-cingulate",
        description: module_name("cingulate"),
        version: env!("CARGO_PKG_VERSION"),
    });
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");

    let manifest_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    let (source, sha) = record(&manifest_dir);
    println!("cargo:rustc-env=CK_CINGULATE_BUILD_SOURCE={source}");
    if let Some(sha) = sha {
        println!("cargo:rustc-env=CK_CINGULATE_BUILD_GIT_SHA={sha}");
    }
}

/// The build source and, when one is known, its full commit.
fn record(manifest_dir: &Path) -> (&'static str, Option<String>) {
    if let Some(sha) = std::env::var("GITHUB_SHA")
        .ok()
        .map(|sha| sha.trim().to_owned())
        .filter(|sha| is_full_sha(sha))
    {
        return ("clean", Some(sha));
    }

    // `cargo package` writes this file into every packaged crate. Its presence
    // means the source came from crates.io or a tarball, and any git checkout
    // around it belongs to something else.
    if manifest_dir.join(".cargo_vcs_info.json").exists() {
        return ("no_git_dir", None);
    }

    let git = |args: &[&str]| git(manifest_dir, args);
    match git(&["rev-parse", "--git-dir"]) {
        Git::Output(_) => {}
        Git::Failed => return ("no_git_dir", None),
        Git::Unavailable => return ("never_derived", None),
    }

    watch_git_paths(manifest_dir);

    let Git::Output(sha) = git(&["rev-parse", "HEAD"]) else {
        return ("never_derived", None);
    };
    // A SHA-256 repository's 64-character commits are not a canonical
    // `build_git_sha`, so they are reported as never derived.
    if !is_full_sha(&sha) {
        return ("never_derived", None);
    }
    // `--no-optional-locks` stops status from rewriting the watched index,
    // which would rerun this script on every build. An empty listing is the
    // only answer that certifies a clean tree.
    let clean = Command::new("git")
        .current_dir(manifest_dir)
        .args(["--no-optional-locks", "status", "--porcelain"])
        .output()
        .is_ok_and(|out| out.status.success() && out.stdout.is_empty());
    (if clean { "clean" } else { "dirty" }, Some(sha))
}

/// Rerun this script when HEAD moves, the branch it names moves, or the index
/// changes. Worktrees keep these files outside `.git`, so git resolves them.
fn watch_git_paths(manifest_dir: &Path) {
    let mut names = vec![
        "HEAD".to_owned(),
        "packed-refs".to_owned(),
        "index".to_owned(),
    ];
    if let Git::Output(branch) = git(manifest_dir, &["symbolic-ref", "-q", "HEAD"]) {
        names.push(branch);
    }
    for name in names {
        let Git::Output(path) = git(manifest_dir, &["rev-parse", "--git-path", &name]) else {
            continue;
        };
        // git prints this path relative to the directory it ran in, or
        // absolute for a worktree; joining handles both.
        let path = manifest_dir.join(path);
        // Cargo reruns the script on every build while a watched path is
        // missing, so a branch that lives only in packed-refs is not watched.
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

enum Git {
    /// git ran, succeeded and printed this trimmed, non-empty line.
    Output(String),
    /// git ran and failed, or printed nothing.
    Failed,
    /// git could not be started.
    Unavailable,
}

fn git(dir: &Path, args: &[&str]) -> Git {
    let Ok(output) = Command::new("git").current_dir(dir).args(args).output() else {
        return Git::Unavailable;
    };
    if !output.status.success() {
        return Git::Failed;
    }
    match String::from_utf8(output.stdout) {
        Ok(text) if !text.trim().is_empty() => Git::Output(text.trim().to_owned()),
        _ => Git::Failed,
    }
}

/// A canonical `build_git_sha`: exactly 40 lowercase hexadecimal characters.
fn is_full_sha(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
