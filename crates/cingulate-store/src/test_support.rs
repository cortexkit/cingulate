use std::path::Path;

use tempfile::{Builder, TempDir};

pub(crate) fn scratch_dir(prefix: &str) -> TempDir {
    Builder::new().prefix(prefix).tempdir().unwrap()
}

/// Treat failed cleanup as a test failure: an open SQLite handle can block it on Windows.
/// Declare the directory after any store fields so the handles close first.
pub(crate) struct ScratchDir(Option<TempDir>);

impl ScratchDir {
    pub(crate) fn new(prefix: &str) -> Self {
        Self(Some(scratch_dir(prefix)))
    }

    pub(crate) fn path(&self) -> &Path {
        self.0.as_ref().unwrap().path()
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let closed = self.0.take().unwrap().close();
        // A second panic while a failed test unwinds would end the whole test program.
        if !std::thread::panicking() {
            closed.unwrap();
        }
    }
}
