//! Existing directory access is prepared at download admission, except when
//! early pruning needs a complete destination walk before downloads begin.

use super::{Destination, Download, ObjectKind};
use crate::cli::WidenDirs;
use crate::proto::{DirectoryMode, TargetCondition};
use crate::rooted::{RelativePath, Root};
use crate::sys::absent_or_nondirectory;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

/// Paths are bytes beneath the destination root: pruning can meet local
/// names that are not UTF-8.
pub(super) struct TemporaryAccess {
    root: Arc<Root>,
    mode: WidenDirs,
    /// A contents source fills the destination directory itself.
    contents: bool,
    /// Pruning lists the directories the copy fills.
    pruning: bool,
    prepared: HashSet<Vec<u8>>,
    widened: BTreeMap<Vec<u8>, DirectoryMode>,
}

/// Owner read and search, to list a directory.
pub(super) const LIST: u32 = 0o500;
/// Owner write and search, to change a directory's entries.
pub(super) const CHANGE: u32 = 0o300;

impl TemporaryAccess {
    pub(super) fn new(root: Arc<Root>, mode: WidenDirs, contents: bool, pruning: bool) -> Self {
        Self {
            root,
            mode,
            contents,
            pruning,
            prepared: HashSet::new(),
            widened: BTreeMap::new(),
        }
    }

    /// Only `all` enters a destination-only directory pruning cannot read;
    /// `rsync`, as rsync does, only empties the ones it can.
    pub(super) fn enters_unreadable(&self) -> bool {
        self.mode == WidenDirs::All
    }

    pub(super) fn prepare(&mut self, destination: &Destination, jobs: &[Download]) -> Result<()> {
        if self.mode == WidenDirs::None {
            return Ok(());
        }
        let mut paths = BTreeSet::new();
        // The directory opened as the destination: under `all` always, the
        // one the copy goes into; under `rsync` only one a contents source
        // fills.
        if self.mode == WidenDirs::All || destination.prefix.is_empty() && self.contents {
            paths.insert(Vec::new());
        }
        for job in jobs {
            for (index, _) in job.path.match_indices('/') {
                let parent = &job.path[..index];
                if super::super::prune::beneath(parent.as_bytes(), destination.prefix.as_bytes())
                    .is_some()
                {
                    paths.insert(parent.as_bytes().to_vec());
                }
            }
            if job.kind == ObjectKind::Dir {
                paths.insert(job.path.as_bytes().to_vec());
            }
        }
        // Downloads change the entries of the directories they fill, which
        // pruning also lists.
        let access = if self.pruning { CHANGE | LIST } else { CHANGE };
        // Parents precede descendants. Remember successful inspections as well
        // as changes: siblings do not need another stat/chmod of their parent.
        for path in paths {
            if self.prepared.contains(&path) {
                continue;
            }
            let relative = RelativePath::new(&path)?;
            let found = match destination.root.metadata_optional(&relative) {
                // Beneath what is not there yet, or no directory, there is
                // nothing to widen. The download creates it or fails.
                Err(error) if absent_or_nondirectory(&error) => None,
                found => found?,
            };
            if let Some(metadata) = found {
                if metadata.is_dir() {
                    let condition = TargetCondition::MatchesFingerprint {
                        dev: metadata.dev,
                        ino: metadata.ino,
                        ctime: metadata.ctime,
                        ctime_nsec: metadata.ctime_nsec,
                    };
                    if let Some(saved) = crate::fsops::widen_directory(
                        &destination.root,
                        &relative,
                        condition,
                        access,
                        Path::new(OsStr::from_bytes(&path)),
                    )? {
                        self.widened.entry(path.clone()).or_insert(saved);
                    }
                }
            }
            self.prepared.insert(path);
        }
        Ok(())
    }

    /// Give one existing directory that pruning must enter (`LIST`) or
    /// empty (`CHANGE`) that owner permission, if the mode allows it. Returns
    /// whether its mode changed. A directory widened before keeps the mode it
    /// had first, and is identified without its changed change time.
    pub(super) fn prepare_for_pruning(
        &mut self,
        root: &crate::rooted::Root,
        path: &[u8],
        metadata: &crate::rooted::RootMetadata,
        access: u32,
    ) -> Result<bool> {
        if self.mode == WidenDirs::None {
            return Ok(false);
        }
        let condition = if self.widened.contains_key(path) {
            TargetCondition::Matches {
                dev: metadata.dev,
                ino: metadata.ino,
            }
        } else {
            TargetCondition::MatchesFingerprint {
                dev: metadata.dev,
                ino: metadata.ino,
                ctime: metadata.ctime,
                ctime_nsec: metadata.ctime_nsec,
            }
        };
        let saved = crate::fsops::widen_directory(
            root,
            &RelativePath::new(path)?,
            condition,
            access,
            Path::new(OsStr::from_bytes(path)),
        )?;
        Ok(saved.is_some_and(|saved| {
            self.widened.entry(path.to_vec()).or_insert(saved);
            true
        }))
    }

    /// A directory pruning removed has no mode to restore.
    pub(super) fn forget(&mut self, path: &[u8]) {
        self.widened.remove(path);
    }

    pub(super) fn into_restorations(mut self) -> BTreeMap<Vec<u8>, DirectoryMode> {
        std::mem::take(&mut self.widened)
    }
}

/// A copy can end before it gets to that, as one does in which nothing can happen any more.
impl Drop for TemporaryAccess {
    fn drop(&mut self) {
        // What is beneath a directory first, since that may be closed again.
        for (path, saved) in std::mem::take(&mut self.widened).into_iter().rev() {
            let label = match &*path {
                b"" => Path::new("."),
                path => Path::new(OsStr::from_bytes(path)),
            };
            let restored = RelativePath::new(&path).and_then(|path| {
                crate::fsops::restore_directory_mode(&self.root, &path, saved, label)
            });
            if let Err(error) = restored {
                crate::output::diagnostic!("syq: {error:#}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn job(path: &str) -> Download {
        Download {
            expression_path: path.into(),
            expression_destination_path: path.into(),
            kind: ObjectKind::File,
            key: path.into(),
            path: path.into(),
            size: 1,
            listed: None,
            mapping: None,
            copy_source: None,
            source_object: None,
        }
    }

    #[test]
    fn queued_downloads_keep_original_directory_permissions() {
        let temporary = crate::test_support::tempdir().unwrap();
        for name in ["first", "later"] {
            fs::create_dir(temporary.path().join(name)).unwrap();
            fs::set_permissions(
                temporary.path().join(name),
                fs::Permissions::from_mode(0o500),
            )
            .unwrap();
        }
        let destination = Destination {
            root: Arc::new(Root::open(temporary.path()).unwrap()),
            prefix: String::new(),
        };
        let mut access =
            TemporaryAccess::new(destination.root.clone(), WidenDirs::Rsync, true, false);
        access.prepare(&destination, &[job("first/one")]).unwrap();
        assert_eq!(
            fs::metadata(temporary.path().join("later")).unwrap().mode() & 0o777,
            0o500
        );
        assert!(!access.prepared.contains(b"later".as_slice()));
        access.prepare(&destination, &[job("first/two")]).unwrap();
        assert_eq!(
            access
                .widened
                .get(b"first".as_slice())
                .map(|saved| saved.mode),
            (unsafe { libc::geteuid() } != 0).then_some(0o500)
        );
        access.prepare(&destination, &[job("later/one")]).unwrap();
        for (path, saved) in access.into_restorations() {
            crate::fsops::restore_directory_mode(
                &destination.root,
                &RelativePath::new(&path).unwrap(),
                saved,
                Path::new(OsStr::from_bytes(&path)),
            )
            .unwrap();
        }
        for name in ["first", "later"] {
            assert_eq!(
                fs::metadata(temporary.path().join(name)).unwrap().mode() & 0o777,
                0o500
            );
            fs::set_permissions(
                temporary.path().join(name),
                fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
    }

    #[test]
    fn nothing_is_widened_beneath_what_is_no_directory() {
        let temporary = crate::test_support::tempdir().unwrap();
        fs::write(temporary.path().join("file"), b"keep").unwrap();
        std::os::unix::fs::symlink("file", temporary.path().join("link")).unwrap();
        let destination = Destination {
            root: Arc::new(Root::open(temporary.path()).unwrap()),
            prefix: String::new(),
        };
        for mode in [WidenDirs::Rsync, WidenDirs::All] {
            let mut access = TemporaryAccess::new(destination.root.clone(), mode, true, false);
            for path in ["missing/deep/one", "file/deep/one", "link/deep/one"] {
                access.prepare(&destination, &[job(path)]).unwrap();
            }
            assert!(access.widened.is_empty());
        }
        assert!(!temporary.path().join("missing").exists());
    }

    #[test]
    fn conservative_downloads_do_not_prepare_directory_access() {
        let temporary = crate::test_support::tempdir().unwrap();
        let destination = Destination {
            root: Arc::new(Root::open(temporary.path()).unwrap()),
            prefix: String::new(),
        };
        let mut access =
            TemporaryAccess::new(destination.root.clone(), WidenDirs::None, true, false);
        access
            .prepare(&destination, &[job("missing/file")])
            .unwrap();
        assert!(access.prepared.is_empty());
        assert!(access.widened.is_empty());
        assert!(!temporary.path().join("missing").exists());
    }
}
