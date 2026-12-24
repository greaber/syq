//! Keep the destination directory selected before a producer starts. A
//! directory serves many entries, but each reservation is good only once.
use super::*;
use std::{
    collections::HashMap,
    sync::{Arc, Weak},
};

#[derive(Default)]
pub(super) struct Parents {
    entries: HashMap<u64, (Arc<File>, Vec<u8>)>,
    directories: HashMap<(u64, u64), Weak<File>>,
    limit: Option<usize>,
}

impl Parents {
    pub fn contains(&self, id: u64) -> bool {
        self.entries.contains_key(&id)
    }

    pub fn cancel(&mut self, id: u64) {
        self.entries.remove(&id);
    }

    /// When pinning an additional directory would take the space of
    /// active workers, leave this entry for the ordinary stream open.
    pub fn save(&mut self, id: u64, selection: PinnedPath) -> Result<()> {
        anyhow::ensure!(!self.contains(id), "duplicate stream admission");
        anyhow::ensure!(
            self.entries.len() < batch::WINDOW,
            "too many waiting producers"
        );
        let (directory, name) = match selection {
            PinnedPath::Leaf(leaf) => {
                let (parent, name, ..) = leaf.into_parts();
                (parent, name.into_bytes())
            }
            PinnedPath::Missing(missing) => {
                let (mut parent, mut components) = missing.into_parts();
                let name = components.pop_back().context("missing stream filename")?;
                if !components.is_empty() {
                    let path =
                        RelativePath::new(&components.into_iter().collect::<Vec<_>>().join(&b'/'))?;
                    let root = Root::from_nearest_directory(parent, &path, false)?;
                    parent = root.create_open_directory(&path, 0o777)?;
                }
                (parent, name)
            }
            _ => bail!("expected a stream file or an absent path"),
        };
        let metadata = directory.metadata()?;
        let key = (metadata.dev(), metadata.ino());
        let parent = match self.directories.get(&key).and_then(Weak::upgrade) {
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
                    self.directories
                        .retain(|_, parent| parent.strong_count() > 0);
                    if self.directories.len() >= limit {
                        return Ok(());
                    }
                }
                let shared = Arc::new(directory);
                self.directories.insert(key, Arc::downgrade(&shared));
                shared
            }
        };
        self.entries.insert(id, (parent, name));
        Ok(())
    }

    /// Inspect the leaf again to enforce the placement policy at the
    /// actual write, beneath the very same directory as before.
    pub fn take(&mut self, id: u64) -> Result<PinnedPath> {
        let (directory, name) = self
            .entries
            .remove(&id)
            .context("unknown stream admission")?;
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
