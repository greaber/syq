//! Remembers the servers whose data port did not answer.
//!
//! A firewall that drops packets looks like a slow network. To be sure, a copy
//! waits for an answer much longer than one usually takes, and then sends its
//! data over SSH. Where that happened within the last day, a copy waits only
//! as long as an answer usually takes. So it still notices if the port has
//! been opened, or if this computer is on another network now.
//!
//! The memory is an empty file for each server in the cache directory. A copy
//! works without it.

use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long a server is remembered. The first copy after that waits as long as
/// if it were a new one, so a server that always answers late is found again.
const REMEMBERED: Duration = Duration::from_secs(24 * 60 * 60);

/// What an answer may take beyond a round trip over SSH on a busy machine.
const MARGIN: Duration = Duration::from_millis(20);

/// One server's data ports.
#[derive(Debug, Default)]
pub(crate) struct BlockedPort {
    /// Exists while they are remembered. None without a cache directory.
    mark: Option<PathBuf>,
    remembered: bool,
}

impl BlockedPort {
    /// The data `ports` of the server that SSH reaches as `host` at `port`.
    pub(super) fn look_up(host: &str, port: Option<u16>, ports: (u16, u16)) -> Self {
        crate::user_dirs::cache_dir()
            .map(|cache| Self::look_up_in(&cache.join("syq/no-tcp"), host, port, ports))
            .unwrap_or_default()
    }

    fn look_up_in(directory: &Path, host: &str, port: Option<u16>, ports: (u16, u16)) -> Self {
        use sha2::{Digest, Sha256};
        let server = format!("{host}\n{port:?}\n{ports:?}");
        let name: String = Sha256::digest(server.as_bytes())[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let mark = directory.join(name);
        Self {
            remembered: is_recent(&mark),
            mark: Some(mark),
        }
    }

    /// How long to wait for an answer: `usual`, or less if none came last time.
    pub(super) fn wait(&self, round_trip: Option<Duration>, usual: Duration) -> Duration {
        match round_trip {
            Some(time) if self.remembered => (time + time / 2 + MARGIN).min(usual),
            _ => usual,
        }
    }

    /// An address accepted a connection.
    pub(super) fn answered(&self) {
        if let Some(mark) = self.mark.as_ref().filter(|_| self.remembered) {
            let _ = std::fs::remove_file(mark);
        }
    }

    /// No address accepted a connection in time. A short wait is no reason to
    /// remember that any longer.
    pub(super) fn did_not_answer(&self) {
        let Some(mark) = self.mark.as_ref().filter(|_| !self.remembered) else {
            return;
        };
        let Some(directory) = mark.parent() else {
            return;
        };
        if std::fs::create_dir_all(directory).is_err() {
            return;
        }
        for old in std::fs::read_dir(directory).into_iter().flatten().flatten() {
            if !is_recent(&old.path()) {
                let _ = std::fs::remove_file(old.path());
            }
        }
        let _ = std::fs::write(mark, "");
    }
}

fn is_recent(mark: &Path) -> bool {
    std::fs::metadata(mark)
        .and_then(|mark| mark.modified())
        // A mark from the future was made before the clock was set back.
        .is_ok_and(|made| made.elapsed().is_ok_and(|age| age < REMEMBERED))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PORTS: (u16, u16) = (47600, 47699);

    #[test]
    fn a_server_is_remembered_until_it_answers() {
        let cache = crate::test_support::tempdir().unwrap();
        let directory = cache.path().join("syq/no-tcp");
        let look_up = |host: &str| BlockedPort::look_up_in(&directory, host, None, PORTS);
        let first = look_up("box");
        assert!(!first.remembered);
        first.did_not_answer();
        assert!(look_up("box").remembered);
        assert!(!look_up("other").remembered);
        for (port, ports) in [(Some(22), PORTS), (None, (50000, 50010))] {
            assert!(!BlockedPort::look_up_in(&directory, "box", port, ports).remembered);
        }
        look_up("box").answered();
        assert!(!look_up("box").remembered);
        // One that always answered makes no file.
        look_up("other").answered();
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
    }

    #[test]
    fn a_server_is_forgotten_after_a_day() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = |host: &str| BlockedPort::look_up_in(cache.path(), host, None, PORTS);
        look_up("box").did_not_answer();
        let mark = look_up("box").mark.unwrap();
        let set_age = |age: Duration| {
            let made = std::time::SystemTime::now() - age;
            let file = std::fs::File::options().write(true).open(&mark).unwrap();
            file.set_modified(made).unwrap();
        };
        let hour = Duration::from_secs(3600);
        set_age(REMEMBERED - hour);
        let remembered = look_up("box");
        assert!(remembered.remembered);
        // The short wait does not make the mark any younger.
        remembered.did_not_answer();
        let made = std::fs::metadata(&mark).unwrap().modified().unwrap();
        assert!(made.elapsed().unwrap() > REMEMBERED - 2 * hour);
        set_age(REMEMBERED + hour);
        assert!(!look_up("box").remembered);
        look_up("other").did_not_answer();
        assert!(!mark.exists());
    }

    #[test]
    fn only_a_remembered_server_gets_less_time() {
        let usual = Duration::from_millis(200);
        let wait = |remembered, round_trip: Option<u64>| {
            let port = BlockedPort {
                mark: None,
                remembered,
            };
            port.wait(round_trip.map(Duration::from_millis), usual)
        };
        assert_eq!(wait(false, Some(4)), usual);
        assert_eq!(wait(true, Some(0)), MARGIN);
        assert_eq!(wait(true, Some(40)), Duration::from_millis(80));
        assert_eq!(wait(true, Some(400)), usual);
        assert_eq!(wait(true, None), usual);
    }

    #[test]
    fn a_copy_works_without_a_cache() {
        let cache = crate::test_support::tempdir().unwrap();
        let file = cache.path().join("file");
        std::fs::write(&file, "").unwrap();
        for port in [
            BlockedPort::default(),
            BlockedPort::look_up_in(&file, "box", None, PORTS),
        ] {
            port.did_not_answer();
            port.answered();
            assert!(!port.remembered);
        }
        assert!(file.is_file());
    }
}
