use std::{io, path::Path};

use cingulate_store::{ConsentStore, StorageBackend};
use cortexkit_doctor_conformance::{Adapter, Outcome};

struct Approvals;

impl Adapter for Approvals {
    fn program(&self) -> &Path {
        Path::new(env!("CARGO_BIN_EXE_ck-cingulate"))
    }

    fn seed(&mut self, data: &Path, _config: &Path) -> io::Result<()> {
        // The kit canonicalizes its scratch root. On Windows this can yield a
        // verbatim path, where appending forward slashes would make it invalid.
        let store_path = data
            .join("cortexkit")
            .join(ck_cingulate::MODULE_ID)
            .join("store.db");
        let data = data
            .to_str()
            .ok_or_else(|| io::Error::other("non-UTF-8 data home"))?;
        let store_path = store_path
            .into_os_string()
            .into_string()
            .map_err(|_| io::Error::other("non-UTF-8 store path"))?;
        let mut descriptor = cingulate_store::storage_descriptor(None, data);
        descriptor.storage_namespace = "default".into();
        descriptor.backend = StorageBackend::Sqlite { path: store_path };
        let store = ConsentStore::open(&descriptor, 0)
            .map_err(io::Error::other)?
            .0;
        store
            .enqueue_revoke("entorhinal", "test-grant", None, 1, None, None)
            .map_err(io::Error::other)?;
        Ok(())
    }
}

#[test]
fn conformance_seed_accepts_a_canonical_data_home() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().canonicalize().unwrap();
    let data = root.join("data");
    let config = root.join("config");
    std::fs::create_dir(&data).unwrap();
    std::fs::create_dir(&config).unwrap();

    Approvals
        .seed(&data, &config)
        .expect("seed the canonical data home");

    assert!(data
        .join("cortexkit")
        .join("cingulate")
        .join("store.db")
        .is_file());
}

#[test]
fn built_binary_conforms_to_doctor_v1() {
    let results = cortexkit_doctor_conformance::run(&mut Approvals);
    let required = [
        "output.valid",
        "check.read_only",
        "check.full",
        "manifest.valid",
        "manifest.digest",
        "cli.help",
    ];
    for name in required {
        assert!(
            results
                .iter()
                .any(|rule| rule.name == name && rule.outcome == Outcome::Passed),
            "{name}: {results:?}"
        );
    }
    for rule in results {
        if rule.name.starts_with("fix.") {
            // No fix is offered, so the kit must never prompt for approval.
            assert!(matches!(rule.outcome, Outcome::Skipped { .. }), "{rule:?}");
        } else {
            assert_eq!(rule.outcome, Outcome::Passed, "{rule:?}");
        }
    }
}
