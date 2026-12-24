//! Previous copies' sidecars, shared by workers of one endpoint session.
//! A lookup is only a hint. Reading or removing a candidate still goes
//! through the caller's root, writer checks and file validation.
use super::*;
use std::hash::BuildHasher;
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
    last_scan: usize,
}

#[derive(Default)]
struct Cache {
    directories: HashMap<Directory, Cached>,
    /// Hashes of the directories that had no partials, as nearly all have
    /// none. They take no place among the listings, so that files which go
    /// by their size through a whole tree do not list a directory each.
    without: HashSet<u64>,
    clock: u64,
    last_revisit: u64,
    scans: usize,
    #[cfg(test)]
    limits: Option<(usize, usize)>,
}

// Beyond this many, ask again: 19 MiB at most.
const WITHOUT_MAX: usize = 1 << 20;

// Rotate an idle entry after a cache's worth of new scans. When the
// listings are large, reclaim them sooner, one per eight new scans.
// A batch of lookups in a single directory never forces reclamation.
const LARGE_LISTING_TURN: usize = 8;

impl Cache {
    fn max_directories(&self) -> usize {
        #[cfg(test)]
        {
            self.limits
                .map_or(PARTIAL_DIRECTORY_CACHE_MAX, |(directories, _)| directories)
        }
        #[cfg(not(test))]
        {
            PARTIAL_DIRECTORY_CACHE_MAX
        }
    }

    fn max_names(&self) -> usize {
        #[cfg(test)]
        {
            self.limits.map_or(PARTIAL_CACHE_NAMES, |(_, names)| names)
        }
        #[cfg(not(test))]
        {
            PARTIAL_CACHE_NAMES
        }
    }

    fn listing(&mut self, key: &Directory) -> Listing {
        if self
            .without
            .contains(&self.directories.hasher().hash_one(key))
        {
            return Arc::new(OnceLock::from(Some(Vec::new())));
        }
        self.clock += 1;
        if let Some(entry) = self.directories.get_mut(key) {
            // Several lookups in a row can all be for one file. Only
            // returning after other activity shows a directory is in use
            // across a walk, rather than part of a run of new scans.
            if entry.last_used + 1 != self.clock {
                self.last_revisit = self.clock;
            }
            entry.last_used = self.clock;
            entry.last_scan = self.scans;
            return entry.listing.clone();
        }
        self.scans += 1;
        let max_directories = self.max_directories();
        let max_names = self.max_names();
        let full = self.directories.len() == max_directories;
        let large = self.scans.is_multiple_of(LARGE_LISTING_TURN) && self.names() > max_names;
        let turn = if large {
            LARGE_LISTING_TURN
        } else {
            max_directories
        };
        // Periodically rotate an idle listing so that old directories
        // cannot stay pinned through a long run of misses. Above the name
        // budget reclaim memory from the largest idle listing first.
        let idle = if self.scans.is_multiple_of(turn) {
            self.directories
                .iter()
                .filter(|(_, entry)| self.scans - entry.last_scan > turn)
                .filter_map(|(key, entry)| {
                    let names = entry.listing.get()?.as_ref()?.len();
                    Some((key, entry, if large { names } else { 0 }))
                })
                // Break equal-cost ties independently of scan order. Even
                // periodic oldest-first eviction can synchronize with a
                // long cycle and always remove the next directory needed.
                .max_by_key(|(_, entry, names)| {
                    (
                        *names,
                        self.directories
                            .hasher()
                            .hash_one((self.scans, entry.last_used)),
                    )
                })
                .map(|(key, _, _)| key)
        } else {
            None
        };
        // Jobs from different directories deliberately alternate. Always
        // dropping the oldest would remove the next directory in the cycle.
        // Reuse a recently served slot, giving workers still on the latest
        // scan an intervening turn. Prefer any completed scan to a pending one.
        let victim = idle.or_else(|| {
            if !full {
                return None;
            }
            self.directories
                .iter()
                .max_by_key(|(_, entry)| {
                    (
                        entry.listing.get().is_some(),
                        self.scans - entry.last_scan > 1,
                        // Let a group of new directories displace finished
                        // ones before it starts evicting its own members.
                        entry.last_used < self.last_revisit,
                        entry.last_used,
                    )
                })
                .map(|(key, _)| key)
        });
        if let Some(victim) = victim {
            let victim = victim.clone();
            self.directories.remove(&victim);
        }
        let listing = Listing::default();
        self.directories.insert(
            key.clone(),
            Cached {
                listing: listing.clone(),
                last_used: self.clock,
                last_scan: self.scans,
            },
        );
        listing
    }

    fn finished(&mut self, key: &Directory, listing: &Listing) {
        // A slow scan can outlive eviction or a fresh scan of the same path.
        let Some(entry) = self.directories.get_mut(key) else {
            return;
        };
        if !Arc::ptr_eq(&entry.listing, listing) {
            return;
        }
        let names = listing.get().unwrap();
        if names.as_ref().is_none_or(Vec::is_empty) {
            self.directories.remove(key);
            if names.is_some() {
                self.without(key);
            }
        } else {
            self.clock += 1;
            entry.last_used = self.clock;
            entry.last_scan = self.scans;
        }
    }

    fn without(&mut self, key: &Directory) {
        if self.without.len() >= WITHOUT_MAX {
            self.without.clear();
        }
        let hash = self.directories.hasher().hash_one(key);
        self.without.insert(hash);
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
    /// This copy made `directory`, so no earlier copy left a partial in it:
    /// there is nothing to list.
    pub(super) fn made(&self, root: &Root, directory: &RelativePath) {
        let key = (root.identity(), directory.clone());
        self.0.lock().unwrap().without(&key);
    }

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
            #[cfg(debug_assertions)]
            record_test_event(
                "SYQ_TEST_PARTIAL_SCANS",
                format_args!("{}", String::from_utf8_lossy(key.1.as_bytes())),
            )
            .ok()?;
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

    #[cfg(test)]
    pub(super) fn set_limits_for_test(&self, max_directories: usize, max_names: usize) {
        let mut cache = self.0.lock().unwrap();
        assert!(
            cache.directories.is_empty() && cache.scans == 0,
            "partial cache limits must be configured before any scan"
        );
        cache.limits = Some((max_directories, max_names));
    }

    #[cfg(test)]
    pub(super) fn limits(&self) -> (usize, usize) {
        let cache = self.0.lock().unwrap();
        (cache.max_directories(), cache.max_names())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory(n: usize) -> Directory {
        (
            RootIdentity { dev: 1, ino: 2 },
            RelativePath::new(n.to_string().as_bytes()).unwrap(),
        )
    }

    fn complete(cache: &mut Cache, key: &Directory, count: usize) {
        let listing = cache.listing(key);
        if listing.get().is_none() {
            let names = (0..count)
                .map(|_| Name {
                    bytes: Box::default(),
                    removed: false.into(),
                })
                .collect();
            assert!(listing.set(Some(names)).is_ok());
            cache.finished(key, &listing);
        }
    }

    #[test]
    fn an_in_flight_partial_scan_gets_a_turn_after_completion() {
        let mut cache = Cache::default();
        let slow = directory(0);
        let listing = cache.listing(&slow);
        for n in 1..=PARTIAL_DIRECTORY_CACHE_MAX * 2 {
            complete(&mut cache, &directory(n), 257);
        }
        let name = Name {
            bytes: Box::default(),
            removed: false.into(),
        };
        assert!(listing.set(Some(vec![name])).is_ok());
        cache.finished(&slow, &listing);
        assert_eq!(cache.directories[&slow].last_scan, cache.scans);
        complete(&mut cache, &directory(1000), 257);
        assert!(Arc::ptr_eq(&listing, &cache.listing(&slow)));
    }

    /// However many there are, and whatever takes turns with them.
    #[test]
    fn a_directory_without_partials_is_listed_once() {
        let mut cache = Cache::default();
        let count = 4 * PARTIAL_DIRECTORY_CACHE_MAX;
        for _ in 0..3 {
            for n in 0..count {
                complete(&mut cache, &directory(n), 0);
            }
        }
        assert_eq!(cache.scans, count);
        assert!(cache.directories.is_empty());
        assert!(cache.listing(&directory(0)).get().unwrap().is_some());
        // One whose listing fails is asked again.
        let failing = directory(count);
        for scans in 1..3 {
            let listing = cache.listing(&failing);
            assert!(listing.set(None).is_ok());
            cache.finished(&failing, &listing);
            assert_eq!(cache.scans, count + scans);
        }
    }

    #[test]
    fn workers_walking_on_to_new_directories_keep_active_listings() {
        // Each group replaces the previous one. There is nothing to gain
        // by keeping all the finished directories at the workers' expense.
        for names in [1, 257] {
            for width in [1, 2, 3, 7, 8, 9, 15, 16, 17, 31, 32, 33, 48, 63, 64, 65] {
                let mut cache = Cache::default();
                let groups = (4 * PARTIAL_DIRECTORY_CACHE_MAX).div_ceil(width);
                let mut worst = 0;
                for group in 0..groups {
                    let before = cache.scans;
                    for turn in 0..20 {
                        for i in 0..width {
                            let index = group * width + (i + turn) % width;
                            complete(&mut cache, &directory(index), names);
                        }
                    }
                    worst = worst.max(cache.scans - before);
                }
                let directories = groups * width;
                assert!(
                    cache.scans <= 3 * directories && worst <= 5 * width,
                    "{width} active, {names} names, {} scans for {directories}, worst {worst}",
                    cache.scans
                );
            }
        }
    }

    #[test]
    fn missed_scans_leave_hits_on_both_sides_of_the_name_budget() {
        // With equal-size directories the periodic eviction used to cycle
        // through every slot before seeing any of the directories again.
        let cycle = PARTIAL_DIRECTORY_CACHE_MAX * LARGE_LISTING_TURN;
        for names in [255, 256, 257] {
            for count in [88, 129, cycle - 1, cycle, cycle + 1] {
                let mut cache = Cache::default();
                for _ in 0..4 {
                    for i in 0..count {
                        complete(&mut cache, &directory(i), names);
                    }
                }
                let hits = 4 * count - cache.scans;
                assert!(
                    hits >= PARTIAL_DIRECTORY_CACHE_MAX / 2,
                    "{names} names, {count} directories, {hits} hits"
                );
            }
        }
    }
}
