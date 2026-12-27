//! Keep the nearest existing directory selected before a producer starts.
//! A directory serves many entries, but each reservation is good only once.
use super::*;
use crate::rooted::OpenDirectoryKey;
use std::{collections::HashMap, sync::Arc};

#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum Key {
    Shared(OpenDirectoryKey),
    Private(u64),
}

enum Ticket {
    Pinned {
        directory: Arc<File>,
        key: Key,
        name: Vec<u8>,
    },
    /// The mapping directory did not exist yet. All these names will use
    /// the same directory once the first write creates it.
    InMapping(Vec<u8>),
}

#[derive(Default)]
pub(super) struct Parents {
    entries: HashMap<u64, Ticket>,
    directories: HashMap<Key, Arc<File>>,
    limit: Option<usize>,
}

impl Parents {
    pub fn contains(&self, id: u64) -> bool {
        self.entries.contains_key(&id)
    }

    pub fn cancel(&mut self, id: u64) {
        self.remove(id);
    }

    fn remove(&mut self, id: u64) -> Option<Ticket> {
        let ticket = self.entries.remove(&id)?;
        // Only this ticket and the directory table still hold the handle.
        if let Ticket::Pinned { directory, key, .. } = &ticket {
            if Arc::strong_count(directory) == 2 {
                self.directories.remove(key);
            }
        }
        Some(ticket)
    }

    fn has_room(&self, id: u64) -> Result<bool> {
        anyhow::ensure!(!self.contains(id), "duplicate stream admission");
        // Bound reservations independently of the sender's window.
        Ok(self.entries.len() < batch::WINDOW)
    }

    /// Inspect a relative entry through the container checked at the start
    /// of the mapping. An uncreated container needs no per-entry descriptor.
    pub fn mapped(
        ops: &mut crate::fsops::FsOps,
        path: &[u8],
        placement: &StreamPlacement,
        follow: bool,
        create: bool,
    ) -> Result<Option<PinnedPath>> {
        if follow {
            // Only a followed link can lead outside the checked directory.
            // The mapping entry itself must still name a descendant.
            crate::mapping::validate_manifest_path(path, "dst")?;
        }
        let exclusive = placement.existence == crate::cli::Existence::New;
        ops.stream_mapping_directory(create, exclusive)?
            .map(|directory| resolve(directory, path, follow))
            .transpose()
    }

    pub fn save_in_mapping(&mut self, id: u64, path: &[u8]) -> Result<()> {
        if self.has_room(id)? {
            self.entries.insert(id, Ticket::InMapping(path.to_vec()));
        }
        Ok(())
    }

    /// When pinning an additional directory would take the space of
    /// active workers, leave this entry for the ordinary stream open.
    pub fn save(&mut self, id: u64, selection: PinnedPath) -> Result<()> {
        if !self.has_room(id)? {
            return Ok(());
        }
        let (directory, name) = match selection {
            PinnedPath::Leaf(leaf) => {
                let (parent, name, ..) = leaf.into_parts();
                (parent, name.into_bytes())
            }
            PinnedPath::Missing(missing) => {
                let (parent, mut components) = missing.into_parts();
                // Inspection can run far ahead of the producers. Keep the
                // missing suffix and let the actual open create its parents.
                let name = if components.len() > 1 {
                    let suffix = components.make_contiguous().join(&b'/');
                    RelativePath::new(&suffix)?;
                    suffix
                } else {
                    components.pop_back().context("missing stream filename")?
                };
                (parent, name)
            }
            _ => bail!("expected a stream file or an absent path"),
        };
        let key = OpenDirectoryKey::of(&directory)?.map_or(Key::Private(id), Key::Shared);
        let parent = match self.directories.get(&key).cloned() {
            Some(shared) => shared,
            None => {
                let limit = *self.limit.get_or_insert_with(|| {
                    let Ok(limits) = crate::fsops::nofile_limits() else {
                        return 0;
                    };
                    let Ok(open) = crate::fsops::current_open_descriptor_count(limits.rlim_cur)
                    else {
                        return 0;
                    };
                    // This is an optional cache. Keep at least three quarters
                    // of the remaining descriptors for connections and files.
                    (limits.rlim_cur as usize)
                        .saturating_sub(open + 16)
                        .min(4096)
                        / 4
                });
                if self.directories.len() >= limit {
                    return Ok(());
                }
                let shared = Arc::new(directory);
                self.directories.insert(key, shared.clone());
                shared
            }
        };
        self.entries.insert(
            id,
            Ticket::Pinned {
                directory: parent,
                name,
                key,
            },
        );
        Ok(())
    }

    /// Recheck placement beneath the pinned directory. A missing component
    /// that appeared during the callback must not redirect the write.
    pub fn take(
        &mut self,
        id: u64,
        ops: &mut crate::fsops::FsOps,
        placement: &StreamPlacement,
    ) -> Result<PinnedPath> {
        match self.remove(id).context("unknown stream admission")? {
            Ticket::Pinned {
                directory, name, ..
            } => resolve(&directory, &name, false),
            Ticket::InMapping(path) => Self::mapped(ops, &path, placement, false, true)?
                .context("missing mapping destination directory"),
        }
    }
}

fn resolve(directory: &File, name: &[u8], follow: bool) -> Result<PinnedPath> {
    let policy = if follow {
        OperatorSymlinkPolicy::FollowAll
    } else {
        OperatorSymlinkPolicy::Refuse
    };
    OperatorResolver::beneath(directory, !follow, policy)?.resolve(
        name,
        OperatorFinalComponent::UnpinnedEntry {
            follow_symlink: false,
        },
        true,
        &mut Vec::new(),
    )
}

#[test]
fn following_links_still_requires_a_relative_mapping_entry() {
    let tmp = crate::test_support::tempdir().unwrap();
    let path = tmp.path().join("new");
    let mut ops = crate::fsops::FsOps::new();
    assert!(matches!(
        ops.handle(&crate::proto::Request::CheckOperatorDirectory {
            path: crate::fsops::path_bytes(&path),
            allow_missing: true,
            symlink_policy: OperatorSymlinkPolicy::FollowAll,
            require_search: false,
        }),
        Response::DirectorySelection(None)
    ));
    for name in [b"../other".as_slice(), b"/other", b"dir/../../other"] {
        assert!(Parents::mapped(&mut ops, name, &StreamPlacement::default(), true, true).is_err());
        assert!(!path.exists());
    }
}

#[test]
fn admitted_and_later_writes_share_the_new_mapping_directory() {
    use crate::proto::Request;
    let tmp = crate::test_support::tempdir().unwrap();
    let path = tmp.path().join("new");
    let moved = tmp.path().join("moved");
    let mut ops = crate::fsops::FsOps::new();
    assert!(matches!(
        ops.handle(&Request::CheckOperatorDirectory {
            path: crate::fsops::path_bytes(&path),
            allow_missing: true,
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            require_search: false,
        }),
        Response::DirectorySelection(None)
    ));
    let item = |id, inspect| {
        let mut item = batch::Item::read_for_test();
        item.path = format!("file-{id}").into_bytes();
        item.placement.in_mapping = true;
        item.placement.existence = crate::cli::Existence::New;
        item.placement.admission = Some(id);
        item.action = if inspect {
            Action::Inspect
        } else {
            Action::Put {
                data: vec![42],
                hash: item.hash(&[42]),
            }
        };
        item
    };
    let mut batch = |items| {
        let response = ops.handle(&Request::DescriptorCopy(Operation::Batch {
            abort: vec![],
            items,
        }));
        let Response::DescriptorBatch(replies) = response else {
            panic!("unexpected batch response: {response:?}");
        };
        replies.into_iter().map(Result::unwrap).collect::<Vec<_>>()
    };
    assert!(matches!(
        batch(vec![item(1, true), item(2, true)]).as_slice(),
        [
            Outcome::Inspected { skipped: false },
            Outcome::Inspected { skipped: false }
        ]
    ));
    assert!(!path.exists());
    assert!(matches!(
        batch(vec![item(1, false)]).as_slice(),
        [Outcome::Published]
    ));
    std::fs::rename(&path, &moved).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(matches!(
        batch(vec![item(2, false), item(3, true), item(3, false)]).as_slice(),
        [
            Outcome::Published,
            Outcome::Inspected { skipped: false },
            Outcome::Published
        ]
    ));
    assert_eq!(std::fs::read_dir(path).unwrap().count(), 0);
    for id in 1..=3 {
        assert_eq!(
            std::fs::read(moved.join(format!("file-{id}"))).unwrap(),
            [42]
        );
    }
}

#[test]
fn inspection_never_creates_directories_even_when_the_cache_is_full() {
    let tmp = crate::test_support::tempdir().unwrap();
    let directory = File::open(tmp.path()).unwrap();
    let resolver =
        OperatorResolver::beneath(&directory, true, OperatorSymlinkPolicy::Refuse).unwrap();
    for limit in [0, 1] {
        let mut parents = Parents {
            limit: Some(limit),
            ..Default::default()
        };
        let selected = resolver
            .resolve(
                b"missing/nested/file",
                OperatorFinalComponent::UnpinnedEntry {
                    follow_symlink: false,
                },
                true,
                &mut Vec::new(),
            )
            .unwrap();
        parents.save(1, selected).unwrap();
        assert_eq!(parents.contains(1), limit == 1);
        assert!(!tmp.path().join("missing").exists());
        parents.cancel(1);
        assert!(parents.directories.is_empty());
    }
}

#[test]
fn pending_cancellations_do_not_reject_the_next_admission() {
    let tmp = crate::test_support::tempdir().unwrap();
    let dir = Arc::new(File::open(tmp.path()).unwrap());
    let resolver = OperatorResolver::beneath(&dir, true, OperatorSymlinkPolicy::Refuse).unwrap();
    let select = || {
        resolver
            .resolve(
                b"next",
                OperatorFinalComponent::UnpinnedEntry {
                    follow_symlink: false,
                },
                true,
                &mut Vec::new(),
            )
            .unwrap()
    };
    let mut parents = Parents {
        limit: Some(1),
        ..Default::default()
    };
    for id in 0..batch::WINDOW as u64 {
        parents.entries.insert(
            id,
            Ticket::Pinned {
                directory: dir.clone(),
                key: Key::Private(id),
                name: id.to_string().into_bytes(),
            },
        );
    }
    // The full table requests a normal open. The next batch can pin
    // again once an abort arrives.
    parents.save(u64::MAX, select()).unwrap();
    assert!(!parents.contains(u64::MAX));
    parents.cancel(1);
    parents.save(u64::MAX, select()).unwrap();
    assert!(parents.contains(u64::MAX));
    parents.cancel(u64::MAX);
    assert!(parents.directories.is_empty());
}
