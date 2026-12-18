use std::{io, path::Path};

use cingulate_store::{ConsentStore, StorageBackend};
use cortexkit_doctor_conformance::{Adapter, Outcome};

struct Approvals;

impl Adapter for Approvals {
    fn program(&self) -> &Path {
        Path::new(env!("CARGO_BIN_EXE_ck-cingulate"))
    }

    fn seed(&mut self, data: &Path, _config: &Path) -> io::Result<()> {
        let data = data
            .to_str()
            .ok_or_else(|| io::Error::other("non-UTF-8 data home"))?;
        let mut descriptor = cingulate_store::storage_descriptor(None, data);
        descriptor.storage_namespace = "default".into();
        descriptor.backend = StorageBackend::Sqlite {
            path: cortexkit_store_types::sqlite_store_path(data, ck_cingulate::MODULE_ID),
        };
        let store = ConsentStore::open(&descriptor, 0)
            .map_err(io::Error::other)?
            .0;
        store
            .enqueue_revoke("entorhinal", "test-grant", None, 1, None)
            .map_err(io::Error::other)?;
        Ok(())
    }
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
