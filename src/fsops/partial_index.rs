//! Previous copies' sidecars, shared by workers of one endpoint session.
//! A lookup is only a hint. Reading or removing a candidate still goes
//! through the caller's root, writer checks and file validation.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

type Directory = (RootIdentity, RelativePath);
type Listing = Arc<OnceLock<Option<Vec<Name>>>>;

struct Name {
    bytes: Box<[u8]>,
    removed: AtomicBool,
}

impl Name {
    fn stem(&self) -> &[u8] {
        &self.bytes[1..self.bytes.len() - PARTIAL_MARKER.len() - 16]
    }
}

fn scan(root: &Root, directory: &RelativePath) -> Result<Vec<Name>> {
    let mut names = Vec::new();
    root.visit_directory_names(directory, |name| {
        // Skip a partial whose name had no room for any of the basename.
        if name.len() > 1 + PARTIAL_MARKER.len() + 16 && is_partial_name(OsStr::from_bytes(name)) {
            names.push(Name {
                bytes: name.into(),
                removed: false.into(),
            });
        }
    })?;
    names.sort_unstable_by(|a, b| a.stem().cmp(b.stem()));
    Ok(names)
}

struct Cached {
    listing: Listing,
    last_used: u64,
}

#[derive(Default)]
struct Cache {
    directories: HashMap<Directory, Cached>,
    lookups: u64,
    #[cfg(test)]
    scans: usize,
}

// Discovery, preparation, comparison and cleanup can all consult a
// listing before the next directory gets a turn.
const ACTIVE_LOOKUPS: u64 = 4 * PARTIAL_DIRECTORY_CACHE_MAX as u64;

impl Cache {
    fn listing(&mut self, key: &Directory) -> Listing {
        self.lookups += 1;
        if self
            .lookups
            .is_multiple_of(PARTIAL_DIRECTORY_CACHE_MAX as u64)
        {
            self.trim();
        }
        if let Some(entry) = self.directories.get_mut(key) {
            entry.last_used = self.lookups;
            return entry.listing.clone();
        }
        if self.directories.len() == PARTIAL_DIRECTORY_CACHE_MAX {
            // Evict idle listings first. When all are active, the most
            // recent directory has just had a turn. In a cycle of 65
            // directories, evicting the oldest would miss on every file.
            let (victim, _) = self
                .directories
                .iter()
                .min_by_key(|(_, entry)| {
                    let age = self.lookups - entry.last_used;
                    (
                        entry.listing.get().is_none(),
                        (age <= ACTIVE_LOOKUPS).then_some(age),
                    )
                })
                .unwrap();
            let victim = victim.clone();
            self.directories.remove(&victim);
        }
        let listing = Listing::default();
        self.directories.insert(
            key.clone(),
            Cached {
                listing: listing.clone(),
                last_used: self.lookups,
            },
        );
        #[cfg(test)]
        {
            self.scans += 1;
        }
        listing
    }

    fn finished(&mut self, key: &Directory, listing: &Listing) {
        // A slow scan can outlive eviction or a fresh scan of the same path.
        if listing.get().unwrap().is_none() {
            if self
                .directories
                .get(key)
                .is_some_and(|entry| Arc::ptr_eq(&entry.listing, listing))
            {
                self.directories.remove(key);
            }
        } else {
            self.trim();
        }
    }

    fn trim(&mut self) {
        // Equal-sized jobs from different directories deliberately alternate.
        // Give a complete scan a turn through the cache before reclaiming it.
        // Evicting a busy directory on a neighbouring scan would turn every
        // lookup into a full directory read and sort.
        if self.names() > PARTIAL_CACHE_NAMES {
            self.directories.retain(|_, entry| {
                self.lookups - entry.last_used <= ACTIVE_LOOKUPS || entry.listing.get().is_none()
            });
        }
    }

    fn names(&self) -> usize {
        self.directories
            .values()
            .filter_map(|entry| entry.listing.get()?.as_ref())
            .map(Vec::len)
            .sum()
    }
}

#[derive(Default)]
pub(crate) struct PartialDirectories(Mutex<Cache>);

impl PartialDirectories {
    /// Return unknown on a failed scan and discard it so another request
    /// can retry. Only readers of the same directory wait on its I/O.
    fn with_matches<T>(
        &self,
        target: &RootedTarget,
        visit: impl FnOnce(&[u8], &[Name]) -> T,
    ) -> Option<T> {
        let path = Path::new(OsStr::from_bytes(target.relative.as_bytes()));
        let parent = path.parent()?.as_os_str().as_bytes();
        let basename = path.file_name()?.as_bytes();
        let key = (target.root.identity(), RelativePath::new(parent).ok()?);
        let listing = self.0.lock().unwrap().listing(&key);
        let mut loaded = false;
        let names = listing.get_or_init(|| {
            loaded = true;
            scan(&target.root, &key.1).ok()
        });
        if loaded {
            self.0.lock().unwrap().finished(&key, &listing);
        }
        let names = names.as_ref()?;
        let start = names.partition_point(|n| n.stem() < basename);
        let len = names[start..].partition_point(|n| n.stem() == basename);
        Some(visit(parent, &names[start..start + len]))
    }

    pub(super) fn contains(&self, target: &RootedTarget) -> Option<bool> {
        self.with_matches(target, |_, names| {
            names.iter().any(|n| !n.removed.load(Relaxed))
        })
    }

    pub(super) fn names(&self, target: &RootedTarget) -> Option<Vec<PathBytes>> {
        self.with_matches(target, |parent, names| {
            names
                .iter()
                .filter(|n| !n.removed.load(Relaxed))
                .map(|n| join(parent, &n.bytes))
                .collect()
        })
    }

    /// Mark only candidates whose removal succeeded. A concurrent lookup
    /// can observe a stale name, just as when another process removes it.
    pub(super) fn remove(
        &self,
        target: &RootedTarget,
        mut remove: impl FnMut(&[u8]) -> bool,
    ) -> Option<bool> {
        self.with_matches(target, |parent, names| {
            let mut remain = false;
            for name in names {
                if !name.removed.load(Relaxed) {
                    if remove(&join(parent, &name.bytes)) {
                        name.removed.store(true, Relaxed);
                    } else {
                        remain = true;
                    }
                }
            }
            remain
        })
    }

    #[cfg(test)]
    pub(super) fn scans(&self) -> usize {
        self.0.lock().unwrap().scans
    }

    #[cfg(test)]
    pub(super) fn size(&self) -> (usize, usize) {
        let cache = self.0.lock().unwrap();
        (cache.directories.len(), cache.names())
    }
}
