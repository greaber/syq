//! Remembers the latest change of a file in the last listing of a source.
//!
//! A download of a few changed files asks for their contents along with the
//! listing (`early_contents`), so the source has to know which these are. What
//! the destination holds is none of its business, as that can have other files
//! too. So all it gets to hear is something it said itself: when the last of its
//! files had changed (their `ctime`) as the same copy was made before. The
//! others that it has changed or got since then have a later time.
//!
//! The memory is one small file in the cache directory, for the last copies.
//! A copy works without it.

use crate::state_file::{
    open_private_dir, read_private_at, write_atomic_at, DirRule, Durability, FileRule, Publish,
};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// Seconds and nanoseconds.
pub(super) type Time = (i64, u32);

const NAME: &str = "last-listings";
/// How many copies are remembered.
const COPIES: usize = 256;
type Key = [u8; 16];
const KEY: usize = size_of::<Key>();
const RECORD: usize = KEY + size_of::<i64>() + size_of::<u32>();

/// The latest change of a file in a listing.
pub(super) struct LatestChange {
    /// Later times are wrong, and would hide every change until then.
    until: i64,
    found: Option<Time>,
    /// Of this source.
    entries: usize,
    most: usize,
    too_many: bool,
}

impl LatestChange {
    /// Of a listing with fewer entries than `most`, as no contents come with
    /// more.
    pub(super) fn new(most: usize) -> Self {
        let now = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
        Self {
            // The clock of the source may be ahead.
            until: now.as_secs() as i64 + 24 * 60 * 60,
            found: None,
            entries: 0,
            most,
            too_many: false,
        }
    }

    /// What comes next is another source, which may have as many.
    pub(super) fn begin_source(&mut self) {
        self.entries = 0;
    }

    pub(super) fn see(&mut self, entry: &super::Entry) {
        self.entries += 1;
        self.too_many |= self.entries >= self.most;
        let time = (entry.ctime, entry.ctime_nsec);
        if entry.kind == super::Kind::File && entry.ctime <= self.until {
            self.found = self.found.max(Some(time));
        }
    }

    pub(super) fn found(&self) -> Option<Time> {
        self.found.filter(|_| !self.too_many)
    }
}

#[derive(Debug)]
pub(super) struct LastListing {
    /// Where the copy goes, as far as that is here.
    destinations: Vec<PathBuf>,
    /// Where the memory is.
    directory: PathBuf,
    key: Key,
    latest: Option<Time>,
}

impl LastListing {
    /// The last listing for a copy from the `sources`, below `base`, on that server
    /// to the local `destination`, with these `rules` about what it copies.
    pub(super) fn of_download(
        server: &crate::conn::RemoteSpec,
        (base, sources): (Option<&[u8]>, &[super::Location]),
        destination: &super::Location,
        (exact, rules): (bool, &str),
    ) -> Option<Self> {
        let root = super::clean_root(&destination.path);
        let destination = |source: &super::Location| {
            let destination = match exact || source.copies_contents() {
                true => root.clone(),
                false => super::join(&root, &source.basename()),
            };
            std::path::absolute(crate::fsops::resolve(&destination)).ok()
        };
        let destinations = sources
            .iter()
            .map(destination)
            .collect::<Option<Vec<_>>>()?;
        let source = |source: &super::Location| (source.path.clone(), source.copies_contents());
        let copy = (
            (&server.rsh, &server.user, &server.host, server.port),
            (base, sources.iter().map(source).collect::<Vec<_>>()),
            (&destinations, rules),
        );
        let copy = format!("{copy:?}");
        let cache = crate::user_dirs::cache_dir()?;
        Some(Self::look_up_in(cache, copy, destinations))
    }

    /// The last listing for a copy from the local `sources`, below `base`, to the
    /// `destination` on that server.
    pub(super) fn of_upload(
        server: &crate::conn::RemoteSpec,
        (base, sources): (Option<&[u8]>, &[super::Location]),
        destination: &super::Location,
        (exact, rules): (bool, &str),
    ) -> Option<Self> {
        let base = base.map(crate::fsops::resolve).unwrap_or_default();
        let source = |source: &super::Location| {
            let path = base.join(crate::fsops::resolve(&source.path));
            Some((std::path::absolute(path).ok()?, source.copies_contents()))
        };
        let copy = (
            sources.iter().map(source).collect::<Option<Vec<_>>>()?,
            (&server.rsh, &server.user, &server.host, server.port),
            (&destination.path, exact, rules),
        );
        let copy = format!("to {copy:?}");
        let cache = crate::user_dirs::cache_dir()?;
        Some(Self::look_up_in(cache, copy, Vec::new()))
    }

    fn look_up_in(cache: PathBuf, copy: String, destinations: Vec<PathBuf>) -> Self {
        let mut found = Self {
            destinations,
            directory: cache.join("syq"),
            key: blake3::hash(copy.as_bytes()).as_bytes()[..KEY]
                .try_into()
                .expect("a part of the hash"),
            latest: None,
        };
        found.latest = found
            .read()
            .chunks_exact(RECORD)
            .find(|record| record.starts_with(&found.key))
            .map(time);
        found
    }

    pub(super) fn latest_change(&self) -> Option<Time> {
        self.latest
    }

    /// The files have been copied, and this was the latest change.
    pub(super) fn note(&self, latest: Time) {
        if self.latest == Some(latest) {
            return;
        }
        if self.destinations.iter().any(|it| self.is_part_of(it)) {
            return;
        }
        let mut records = self.key.to_vec();
        records.extend(latest.0.to_le_bytes());
        records.extend(latest.1.to_le_bytes());
        for record in self.read().chunks_exact(RECORD) {
            if records.len() < COPIES * RECORD && !record.starts_with(&self.key) {
                records.extend(record);
            }
        }
        let cache = self
            .directory
            .parent()
            .expect("it is in the cache directory");
        let _ = std::fs::create_dir_all(cache);
        let opened = open_private_dir(&self.directory, "cache directory", true, DirRule::Tighten);
        if let Ok(Some(directory)) = opened {
            // Another copy may do this at the same time. The one of both that is
            // forgotten is noted the next time.
            let (publish, durability) = (Publish::Replace, Durability::RenameOnly);
            let name = OsStr::new(NAME);
            let _ = write_atomic_at(&directory, name, &records, 0o600, publish, durability);
        }
    }

    /// Whether the copy can have been of this file, or of a directory that holds
    /// it.
    fn is_part_of(&self, destination: &Path) -> bool {
        // It can also have been of a symlink there, or of a file with a name that
        // is the same on this file system.
        let identity = |path: &Path| {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::symlink_metadata(path).ok()?;
            Some((metadata.dev(), metadata.ino()))
        };
        // `rsync` can have taken a name for that of the file itself.
        let named = [Some(destination), destination.parent()];
        let is_itself = identity(&self.directory.join(NAME)).is_some_and(|memory| {
            named
                .into_iter()
                .flatten()
                .any(|it| identity(it) == Some(memory))
        });
        let destination = destination.canonicalize().or_else(|error| {
            let file = destination.parent().filter(|file| file.is_file());
            file.map_or(Err(error), |file| file.canonicalize())
        });
        // As much of this path as there is.
        let Some((directory, rest)) = self.directory.ancestors().find_map(|directory| {
            let rest = self.directory.strip_prefix(directory).ok()?;
            Some((directory.canonicalize().ok()?, rest))
        }) else {
            return true;
        };
        let is_name = |part| matches!(part, std::path::Component::Normal(_));
        let memory = directory.join(rest).join(NAME);
        !rest.components().all(is_name)
            || match destination {
                Ok(copied) => memory.starts_with(copied),
                // The copy can have left that out.
                Err(error) => error.kind() != std::io::ErrorKind::NotFound,
            }
            || is_itself
    }

    /// The records, those of the last copies first.
    fn read(&self) -> Vec<u8> {
        let rule = DirRule::NoGroupOther;
        let directory = open_private_dir(&self.directory, "cache directory", false, rule);
        let Ok(Some(directory)) = directory else {
            return Vec::new();
        };
        let (most, rule) = (COPIES * RECORD, FileRule::NoGroupOther);
        read_private_at(
            &directory,
            OsStr::new(NAME),
            "the last listings",
            most,
            rule,
        )
        .ok()
        .flatten()
        .unwrap_or_default()
    }
}

fn time(record: &[u8]) -> Time {
    let (seconds, nanoseconds) = record[KEY..].split_at(size_of::<i64>());
    (
        i64::from_le_bytes(seconds.try_into().expect("eight bytes")),
        u32::from_le_bytes(nanoseconds.try_into().expect("four bytes")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_in_the_future_does_not_count() {
        let mut latest = LatestChange::new(1000);
        let mut entry = crate::scan::tests::entry();
        assert_eq!(latest.found(), None);
        for (time, found) in [(5, 5), (7, 7), (6, 7), (i64::MAX, 7)] {
            entry.ctime = time;
            latest.see(&entry);
            assert_eq!(latest.found().unwrap().0, found);
        }
        entry.kind = super::super::Kind::Dir;
        entry.ctime = 8;
        latest.see(&entry);
        assert_eq!(latest.found().unwrap().0, 7);
        // Each source can have as many.
        for _ in 0..2 {
            latest.begin_source();
            for _ in 0..999 {
                latest.see(&entry);
            }
            assert_eq!(latest.found().unwrap().0, 7);
        }
        latest.see(&entry);
        latest.begin_source();
        assert_eq!(latest.found(), None);
    }

    #[test]
    fn the_last_copies_are_remembered() {
        let cache = crate::test_support::tempdir().unwrap();
        std::fs::create_dir(cache.path().join("elsewhere")).unwrap();
        let look_up = |copy: &str| {
            let cache_directory = cache.path().join("new");
            let destination = cache.path().join("elsewhere");
            LastListing::look_up_in(cache_directory, copy.into(), vec![destination])
        };
        assert_eq!(look_up("one").latest_change(), None);
        look_up("one").note((-5, 6));
        look_up("two").note((7, 8));
        assert_eq!(look_up("one").latest_change(), Some((-5, 6)));
        look_up("one").note((9, 10));
        assert_eq!(look_up("one").latest_change(), Some((9, 10)));
        assert_eq!(look_up("two").latest_change(), Some((7, 8)));
        // Nobody can tell where this leads.
        let nowhere = cache.path().join("missing/../new");
        let nowhere = || {
            let destination = cache.path().join("elsewhere");
            LastListing::look_up_in(nowhere.clone(), "three".into(), vec![destination])
        };
        nowhere().note((1, 2));
        assert!(!cache.path().join("missing").exists());
        assert_eq!(look_up("three").latest_change(), None);
        // The one that was noted the longest ago is forgotten first.
        for copy in 0..COPIES - 1 {
            look_up(&copy.to_string()).note((1, 0));
        }
        assert_eq!(look_up("two").latest_change(), None);
        assert_eq!(look_up("one").latest_change(), Some((9, 10)));
        assert_eq!(look_up("0").latest_change(), Some((1, 0)));
        let file = cache.path().join("new/syq").join(NAME);
        assert_eq!(file.metadata().unwrap().len() as usize, COPIES * RECORD);
        // One that is damaged is replaced.
        std::fs::write(&file, vec![0; COPIES * RECORD + 1]).unwrap();
        assert_eq!(look_up("one").latest_change(), None);
        look_up("one").note((11, 12));
        assert_eq!(look_up("one").latest_change(), Some((11, 12)));
    }

    #[test]
    fn another_name_of_the_memory_is_the_memory() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = |copy: &str, destination: &str| {
            let destination = cache.path().join(destination);
            LastListing::look_up_in(cache.path().to_owned(), copy.into(), vec![destination])
        };
        look_up("one", "elsewhere").note((1, 0));
        // As on a file system that takes capital letters for others.
        let memory = cache.path().join("syq").join(NAME);
        std::fs::hard_link(&memory, cache.path().join("syq/LAST-LISTINGS")).unwrap();
        look_up("two", "syq/LAST-LISTINGS").note((2, 0));
        assert_eq!(look_up("two", "elsewhere").latest_change(), None);
        look_up("two", "elsewhere").note((2, 0));
        assert_eq!(look_up("two", "elsewhere").latest_change(), Some((2, 0)));
        // A link that leads somewhere else has the name, too.
        std::fs::remove_file(&memory).unwrap();
        std::os::unix::fs::symlink("nowhere", &memory).unwrap();
        look_up("three", &format!("syq/{NAME}")).note((3, 0));
        look_up("three", &format!("syq/{NAME}/name")).note((3, 0));
        assert_eq!(std::fs::read_link(&memory).unwrap(), Path::new("nowhere"));
    }
}
