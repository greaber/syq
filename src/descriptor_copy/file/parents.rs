//! Keep the destination directory selected before a producer starts. A
//! directory serves many entries, but each reservation is good only once.
use super::*;
use crate::rooted::OpenDirectoryKey;
use std::{collections::HashMap, sync::Arc};

#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum Key {
    Shared(OpenDirectoryKey),
    Private(u64),
}

struct Ticket {
    directory: Arc<File>,
    key: Key,
    name: Vec<u8>,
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
        if Arc::strong_count(&ticket.directory) == 2 {
            self.directories.remove(&ticket.key);
        }
        Some(ticket)
    }

    /// When pinning an additional directory would take the space of
    /// active workers, leave this entry for the ordinary stream open.
    pub fn save(&mut self, id: u64, selection: PinnedPath) -> Result<()> {
        anyhow::ensure!(!self.contains(id), "duplicate stream admission");
        // A producer can fail while this control turn is still admitting
        // others. Its cancellation travels on the next turn. Use a normal
        // range open for overflow, as for a tight descriptor budget.
        if self.entries.len() >= batch::WINDOW {
            return Ok(());
        }
        let (directory, name) = match selection {
            PinnedPath::Leaf(leaf) => {
                let (parent, name, ..) = leaf.into_parts();
                (parent, name.into_bytes())
            }
            PinnedPath::Missing(missing) => {
                let (mut parent, mut components) = missing.into_parts();
                if components.len() > 1 {
                    let path = RelativePath::new(&components.make_contiguous().join(&b'/'))?;
                    let root = Root::from_nearest_directory(parent, &path, false)?;
                    parent = root
                        .resolve_parent_creating(&path, 0o777)?
                        .directory()
                        .try_clone()?;
                }
                let name = components.pop_back().context("missing stream filename")?;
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
            Ticket {
                directory: parent,
                name,
                key,
            },
        );
        Ok(())
    }

    /// Inspect the leaf again to enforce the placement policy at the
    /// actual write, beneath the very same directory as before.
    pub fn take(&mut self, id: u64) -> Result<PinnedPath> {
        let Ticket {
            directory, name, ..
        } = self.remove(id).context("unknown stream admission")?;
        OperatorResolver::beneath(&directory, true, OperatorSymlinkPolicy::Refuse)?.resolve(
            &name,
            OperatorFinalComponent::UnpinnedEntry {
                follow_symlink: false,
            },
            true,
            &mut Vec::new(),
        )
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
            Ticket {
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
