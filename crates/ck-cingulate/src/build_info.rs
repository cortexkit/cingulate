//! What this binary was built from, as `build.rs` recorded it: the version
//! line `--version` prints and the provenance block the module manifest
//! declares to the daemon.

use subc_protocol::manifest::{
    build_provenance_from_source, BuildGitShaSource, GitTreeState, ManifestProvenance,
};

/// Provenance for this build: the commit when the tree was clean, otherwise
/// the reason there is none.
pub fn build_provenance() -> ManifestProvenance {
    provenance_for(source_from(
        option_env!("CK_CINGULATE_BUILD_SOURCE"),
        option_env!("CK_CINGULATE_BUILD_GIT_SHA"),
    ))
}

/// `ck-cingulate <version> (commit <full commit>)`, or just
/// `ck-cingulate <version>` when the build declares no commit. The commit is
/// printed in full because placement tooling reads it from this line to record
/// which source a staged binary came from, and a short prefix can't name one.
pub fn version_line() -> String {
    version_line_for(env!("CARGO_PKG_VERSION"), &build_provenance())
}

/// Read the two values `build.rs` recorded. They are parameters, not read
/// here, so tests can check every case without rebuilding.
fn source_from<'a>(source: Option<&str>, sha: Option<&'a str>) -> BuildGitShaSource<'a> {
    match (source, sha) {
        (Some("clean"), Some(revision)) => BuildGitShaSource::Git {
            revision,
            tree_state: GitTreeState::Clean,
        },
        (Some("dirty"), Some(revision)) => BuildGitShaSource::Git {
            revision,
            tree_state: GitTreeState::Dirty,
        },
        (Some("no_git_dir"), _) => BuildGitShaSource::NoGitDir,
        _ => BuildGitShaSource::NeverDerived,
    }
}

fn provenance_for(source: BuildGitShaSource<'_>) -> ManifestProvenance {
    // build.rs records only canonical 40-hex commits, so the first call
    // succeeds; if it ever did not, the build claims no commit rather than
    // failing to start.
    build_provenance_from_source(source, None, None).unwrap_or_else(|_| {
        build_provenance_from_source(BuildGitShaSource::NeverDerived, None, None)
            .expect("provenance without a commit or lock digest has nothing to reject")
    })
}

/// The version line names the commit only when the manifest declares it, so
/// the two never disagree.
fn version_line_for(version: &str, provenance: &ManifestProvenance) -> String {
    match provenance.build_git_sha.as_deref() {
        Some(sha) => format!("ck-cingulate {version} (commit {sha})"),
        None => format!("ck-cingulate {version}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use subc_protocol::manifest::BuildGitShaAbsenceReason;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn version_line_shows_the_full_clean_commit() {
        let provenance = provenance_for(source_from(Some("clean"), Some(SHA)));
        assert_eq!(
            version_line_for("1.2.3", &provenance),
            "ck-cingulate 1.2.3 (commit 0123456789abcdef0123456789abcdef01234567)"
        );
    }

    #[test]
    fn version_line_is_plain_without_a_declared_commit() {
        for (source, sha) in [
            (Some("dirty"), Some(SHA)),
            (Some("no_git_dir"), None),
            (Some("never_derived"), None),
            (None, None),
        ] {
            let provenance = provenance_for(source_from(source, sha));
            assert_eq!(
                version_line_for("1.2.3", &provenance),
                "ck-cingulate 1.2.3",
                "{source:?}"
            );
        }
    }

    #[test]
    fn manifest_carries_the_commit_build_rs_recorded() {
        let provenance = provenance_for(source_from(Some("clean"), Some(SHA)));
        let manifest = crate::manifest_with_provenance(provenance);
        let provenance = manifest.provenance.expect("manifest declares provenance");
        assert_eq!(provenance.build_git_sha.as_deref(), Some(SHA));
        assert_eq!(provenance.build_git_sha_absence_reason, None);
    }

    #[test]
    fn manifest_gives_the_reason_when_no_commit_is_declared() {
        for (source, sha, reason) in [
            (
                Some("dirty"),
                Some(SHA),
                BuildGitShaAbsenceReason::DeclinedDirty,
            ),
            (Some("no_git_dir"), None, BuildGitShaAbsenceReason::NoGitDir),
            (
                Some("never_derived"),
                None,
                BuildGitShaAbsenceReason::NeverDerived,
            ),
            // A recorded source without its commit cannot name one.
            (Some("clean"), None, BuildGitShaAbsenceReason::NeverDerived),
            // A malformed commit is never declared.
            (
                Some("clean"),
                Some("0123456789ab"),
                BuildGitShaAbsenceReason::NeverDerived,
            ),
        ] {
            let manifest =
                crate::manifest_with_provenance(provenance_for(source_from(source, sha)));
            let provenance = manifest.provenance.expect("manifest declares provenance");
            assert_eq!(provenance.build_git_sha, None, "{source:?} {sha:?}");
            assert_eq!(
                provenance.build_git_sha_absence_reason,
                Some(reason),
                "{source:?} {sha:?}"
            );
        }
    }

    #[test]
    fn version_line_agrees_with_this_build_manifest() {
        let manifest = crate::manifest();
        let provenance = manifest.provenance.expect("manifest declares provenance");
        assert_eq!(
            version_line(),
            version_line_for(env!("CARGO_PKG_VERSION"), &provenance)
        );
    }
}
