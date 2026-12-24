//! Remembers the servers whose data port did not answer, over TCP or UDP.
//!
//! A firewall that drops packets looks like a slow network. To be sure, a copy
//! waits for an answer much longer than one usually takes, and then sends its
//! data over SSH. Where that happened within the last day, a copy waits only
//! as long as an answer usually takes. So it still notices if the port has
//! been opened, or if this computer is on another network now. An answer that
//! comes later than that is for the next copy.
//!
//! The memory is an empty file for each server in the cache directory. A copy
//! works without it.

use crate::state_file::{open_private_dir, DirRule, Durability, Publish};
use std::ffi::{CString, OsStr};
use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long a server is remembered.
const REMEMBERED: Duration = Duration::from_secs(24 * 60 * 60);

/// What an answer may take beyond a round trip over SSH on a busy machine.
const MARGIN: Duration = Duration::from_millis(20);

/// One server's data ports.
#[derive(Clone, Debug, Default)]
pub(crate) struct BlockedPort {
    /// Exists while they are remembered. None without a cache directory.
    mark: Option<PathBuf>,
    /// There is a mark, but it may be too old.
    marked: bool,
    remembered: bool,
}

impl BlockedPort {
    /// The data `ports` of the server that SSH reaches as `host` at `port`, at
    /// the `addresses` it says it has.
    pub(super) fn look_up<'a>(
        host: &str,
        port: Option<u16>,
        ports: (u16, u16),
        addresses: impl Iterator<Item = &'a str>,
    ) -> Self {
        crate::user_dirs::cache_dir()
            .map(|cache| Self::look_up_in(&cache, host, port, ports, addresses))
            .unwrap_or_default()
    }

    pub(super) fn look_up_in<'a>(
        cache: &Path,
        host: &str,
        port: Option<u16>,
        ports: (u16, u16),
        addresses: impl Iterator<Item = &'a str>,
    ) -> Self {
        use sha2::{Digest, Sha256};
        let mut addresses: Vec<_> = addresses.collect();
        addresses.sort_unstable();
        let server = format!("{host}\n{port:?}\n{ports:?}\n{addresses:?}");
        let name: String = Sha256::digest(server.as_bytes())[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let mark = cache.join("syq/no-tcp").join(name);
        let marked = open_directory(&mark, false).is_some() && mark.symlink_metadata().is_ok();
        Self {
            marked,
            remembered: marked && is_recent(&mark),
            mark: Some(mark),
        }
    }

    pub(super) fn is_remembered(&self) -> bool {
        self.remembered
    }

    /// How long to wait for an answer: `usual`, or less if none came last time.
    pub(super) fn wait(&self, round_trip: Option<Duration>, usual: Duration) -> Duration {
        match round_trip {
            Some(time) if self.remembered => time
                .saturating_add(time / 2)
                .saturating_add(MARGIN)
                .min(usual),
            _ => usual,
        }
    }

    fn mark_and_name(&self) -> Option<(&Path, &OsStr)> {
        let mark = self.mark.as_deref()?;
        Some((mark, mark.file_name()?))
    }

    /// An address accepted a connection, or answered over UDP.
    pub(super) fn answered(&self) {
        if !self.marked {
            return;
        }
        let Some((mark, name)) = self.mark_and_name() else {
            return;
        };
        if let (Some(directory), Ok(name)) =
            (open_directory(mark, false), CString::new(name.as_bytes()))
        {
            // SAFETY: a valid descriptor and a terminated name for the call.
            unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) };
        }
    }

    /// No address did in the usual time.
    pub(super) fn did_not_answer(&self) {
        let Some((mark, name)) = self.mark_and_name() else {
            return;
        };
        if let Some(directory) = open_directory(mark, true) {
            let _ = write_mark(&directory, name);
        }
    }
}

/// The directory of `mark`, if only this user can change what is in it.
fn open_directory(mark: &Path, create: bool) -> Option<File> {
    let directory = mark.parent()?;
    let rule = if create {
        // Like the other caches here.
        let caches = directory.parent()?;
        std::fs::create_dir_all(caches.parent()?).ok()?;
        open_private_dir(caches, "cache directory", true, DirRule::Tighten).ok()??;
        DirRule::Tighten
    } else {
        DirRule::NoGroupOther
    };
    open_private_dir(directory, "cache directory", create, rule).ok()?
}

fn write_mark(directory: &File, name: &OsStr) -> std::io::Result<bool> {
    let (publish, durability) = (Publish::Replace, Durability::RenameOnly);
    crate::state_file::write_atomic_at(directory, name, b"", 0o600, publish, durability)
}

fn is_recent(mark: &Path) -> bool {
    std::fs::symlink_metadata(mark)
        .and_then(|mark| mark.modified())
        // A mark from the future was made before the clock was set back.
        .is_ok_and(|made| made.elapsed().is_ok_and(|age| age < REMEMBERED))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PORTS: (u16, u16) = (47600, 47699);
    const ADDRESSES: [&str; 2] = ["10.0.0.7", "2001:db8::7"];

    fn look_up(cache: &Path, host: &str) -> BlockedPort {
        BlockedPort::look_up_in(cache, host, None, PORTS, ADDRESSES.into_iter())
    }

    #[test]
    fn a_server_is_remembered_until_it_answers() {
        let cache = crate::test_support::tempdir().unwrap();
        let cache = cache.path().join("cache");
        let look_up = |host: &str| look_up(&cache, host);
        let first = look_up("box");
        assert!(!first.remembered);
        first.did_not_answer();
        assert!(look_up("box").remembered);
        assert!(!look_up("other").remembered);
        let remembers = |port, ports, addresses: &[&str]| {
            BlockedPort::look_up_in(&cache, "box", port, ports, addresses.iter().copied())
                .remembered
        };
        assert!(remembers(None, PORTS, &["2001:db8::7", "10.0.0.7"]));
        assert!(!remembers(None, PORTS, &["10.0.0.8"]));
        assert!(!remembers(Some(22), PORTS, &ADDRESSES));
        assert!(!remembers(None, (50000, 50010), &ADDRESSES));
        look_up("box").answered();
        assert!(!look_up("box").remembered);
        // One that always answered makes no file.
        look_up("other").answered();
        let marks = std::fs::read_dir(cache.join("syq/no-tcp")).unwrap();
        assert_eq!(marks.count(), 0);
    }

    #[test]
    fn a_server_is_forgotten_after_a_day() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = |host: &str| look_up(cache.path(), host);
        look_up("box").did_not_answer();
        let mark = look_up("box").mark.unwrap();
        let set_age = |age: Duration| {
            let made = std::time::SystemTime::now() - age;
            let file = std::fs::File::options().write(true).open(&mark).unwrap();
            file.set_modified(made).unwrap();
        };
        let hour = Duration::from_secs(3600);
        set_age(REMEMBERED - hour);
        assert!(look_up("box").remembered);
        set_age(REMEMBERED + hour);
        let forgotten = look_up("box");
        assert!(!forgotten.remembered);
        forgotten.did_not_answer();
        assert!(look_up("box").remembered);
        // The clock was set back since. The next answer still counts.
        let ahead = std::time::SystemTime::now() + hour;
        let file = std::fs::File::options().write(true).open(&mark).unwrap();
        file.set_modified(ahead).unwrap();
        assert!(!look_up("box").remembered);
        look_up("box").answered();
        assert!(!mark.exists());
    }

    #[test]
    fn only_a_remembered_server_gets_less_time() {
        let usual = Duration::from_millis(200);
        let wait = |remembered, round_trip: Option<u64>| {
            let port = BlockedPort {
                mark: None,
                marked: remembered,
                remembered,
            };
            port.wait(round_trip.map(Duration::from_millis), usual)
        };
        assert_eq!(wait(false, Some(4)), usual);
        assert_eq!(wait(true, Some(0)), MARGIN);
        assert_eq!(wait(true, Some(40)), Duration::from_millis(80));
        assert_eq!(wait(true, Some(400)), usual);
        assert_eq!(wait(true, None), usual);
        assert_eq!(wait(true, Some(u64::MAX)), usual);
    }

    #[test]
    fn a_copy_works_without_a_cache_of_its_own() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};
        let temporary = crate::test_support::tempdir().unwrap();
        let path = |name: &str| temporary.path().join(name);
        std::fs::write(path("file"), "").unwrap();
        // Someone else's files, behind a link where the marks would be.
        std::fs::create_dir_all(path("linked/syq")).unwrap();
        std::fs::create_dir(path("theirs")).unwrap();
        let name = look_up(&path("linked"), "box").mark.unwrap();
        let name = name.file_name().unwrap();
        std::fs::write(path("theirs").join(name), "kept").unwrap();
        symlink(path("theirs"), path("linked/syq/no-tcp")).unwrap();
        for port in [
            BlockedPort::default(),
            look_up(&path("file"), "box"),
            look_up(&path("linked"), "box"),
        ] {
            port.did_not_answer();
            port.answered();
            assert!(!port.remembered);
        }
        assert!(!look_up(&path("linked"), "box").remembered);
        let theirs: Vec<_> = std::fs::read_dir(path("theirs")).unwrap().collect();
        assert_eq!(theirs.len(), 1);
        // A directory that others can write to is not believed.
        look_up(&path("own"), "box").did_not_answer();
        let marks = path("own/syq/no-tcp");
        std::fs::set_permissions(&marks, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!look_up(&path("own"), "box").remembered);
        look_up(&path("own"), "box").did_not_answer();
        assert!(look_up(&path("own"), "box").remembered);
    }
}
