//! Self-contained unit-test helpers for `syq-tune` (no paths outside this crate).
use std::path::PathBuf;

pub(crate) fn temp_dir() -> PathBuf {
    let path = std::env::temp_dir();
    std::fs::canonicalize(&path).unwrap_or_else(|error| {
        panic!("resolve temporary fixture root {}: {error}", path.display())
    })
}

pub(crate) fn tempdir() -> std::io::Result<tempfile::TempDir> {
    tempfile::tempdir_in(temp_dir())
}
