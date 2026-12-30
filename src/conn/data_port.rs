//! Remembers whether the data port of a server answered, over TCP or UDP.
//!
//! A firewall that drops packets looks like a slow network. To be sure, a copy
//! waits for an answer much longer than one usually takes, and then sends its
//! data over SSH. Where that happened within the last day, a copy waits only
//! as long as an answer usually takes. So it still notices if the port has
//! been opened, or if this computer is on another network now. An answer that
//! comes later than that is for the next copy.
//!
//! A small copy would be over by then. It waits that long only if an answer came
//! before (`may_answer`). Otherwise it goes over SSH soon, or at once if none came
//! lately (`ControlLimits`).

use super::mark::{Mark, DAY};
use std::path::Path;
use std::time::Duration;

/// What an answer may take beyond a round trip over SSH on a busy machine.
const MARGIN: Duration = Duration::from_millis(20);

/// How long an answer is remembered. If none comes then, a small copy waits in vain
/// once. If this was forgotten too soon, one is slower than it could be.
const ANSWERED: Duration = Duration::from_secs(30 * DAY.as_secs());

/// How long an answer usually takes at most.
pub(super) fn answer_time(round_trip: Duration) -> Duration {
    round_trip
        .saturating_add(round_trip / 2)
        .saturating_add(MARGIN)
}

/// One server's data ports.
#[derive(Clone, Debug, Default)]
pub(crate) struct DataPort {
    blocked: Mark,
    answered: Mark,
}

impl DataPort {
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
        let mut addresses: Vec<_> = addresses.collect();
        addresses.sort_unstable();
        let server = format!("{host}\n{port:?}\n{ports:?}\n{addresses:?}");
        Self {
            blocked: Mark::look_up(cache, "no-tcp", &server, DAY),
            answered: Mark::look_up(cache, "data-port", &server, ANSWERED),
        }
    }

    /// Whether no answer came within the last day.
    pub(super) fn is_blocked(&self) -> bool {
        self.blocked.counts
    }

    /// Whether an answer is likely, as one came before. Or that is not known here, as
    /// nothing is remembered.
    pub(super) fn may_answer(&self) -> bool {
        self.answered.counts || self.answered.path.is_none()
    }

    /// How long to wait for an answer: `usual`, or less if none came last time.
    pub(super) fn wait(&self, round_trip: Option<Duration>, usual: Duration) -> Duration {
        match round_trip {
            Some(time) if self.blocked.counts => answer_time(time).min(usual),
            _ => usual,
        }
    }

    /// An address accepted a connection, or answered over UDP.
    pub(super) fn answered(&self) {
        // Each sets its own mark before it removes the other one, so that two copies at
        // the same time never leave both.
        if !self.answered.counts || !self.answered.is_there() {
            self.answered.set();
        }
        if self.blocked.is_there() {
            self.blocked.remove();
        }
    }

    /// No address did in the usual time.
    pub(super) fn did_not_answer(&self) {
        self.blocked.set();
        self.answered.remove();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PORTS: (u16, u16) = (47600, 47699);
    const ADDRESSES: [&str; 2] = ["10.0.0.7", "2001:db8::7"];

    fn look_up(cache: &Path, host: &str) -> DataPort {
        DataPort::look_up_in(cache, host, None, PORTS, ADDRESSES.into_iter())
    }

    #[test]
    fn a_server_is_remembered_until_it_answers() {
        let cache = crate::test_support::tempdir().unwrap();
        let cache = cache.path().join("cache");
        let look_up = |host: &str| look_up(&cache, host);
        let first = look_up("box");
        assert!(!first.is_blocked());
        first.did_not_answer();
        assert!(look_up("box").is_blocked());
        assert!(!look_up("other").is_blocked());
        let remembers = |port, ports, addresses: &[&str]| {
            DataPort::look_up_in(&cache, "box", port, ports, addresses.iter().copied()).is_blocked()
        };
        assert!(remembers(None, PORTS, &["2001:db8::7", "10.0.0.7"]));
        assert!(!remembers(None, PORTS, &["10.0.0.8"]));
        assert!(!remembers(Some(22), PORTS, &ADDRESSES));
        assert!(!remembers(None, (50000, 50010), &ADDRESSES));
        look_up("box").answered();
        assert!(!look_up("box").is_blocked());
        let marks = std::fs::read_dir(cache.join("syq/no-tcp")).unwrap();
        assert_eq!(marks.count(), 0);
    }

    #[test]
    fn a_server_is_forgotten_after_a_day() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = |host: &str| look_up(cache.path(), host);
        look_up("box").did_not_answer();
        let mark = look_up("box").blocked.path.unwrap();
        let set_age = |age: Duration| {
            let made = std::time::SystemTime::now() - age;
            let file = std::fs::File::options().write(true).open(&mark).unwrap();
            file.set_modified(made).unwrap();
        };
        let hour = Duration::from_secs(3600);
        set_age(DAY - hour);
        assert!(look_up("box").is_blocked());
        set_age(DAY + hour);
        let forgotten = look_up("box");
        assert!(!forgotten.is_blocked());
        forgotten.did_not_answer();
        assert!(look_up("box").is_blocked());
        // The clock was set back since. The next answer still counts.
        let ahead = std::time::SystemTime::now() + hour;
        let file = std::fs::File::options().write(true).open(&mark).unwrap();
        file.set_modified(ahead).unwrap();
        assert!(!look_up("box").is_blocked());
        look_up("box").answered();
        assert!(!mark.exists());
    }

    #[test]
    fn an_answer_is_likely_once_one_came() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = |host: &str| look_up(cache.path(), host);
        assert!(!look_up("box").may_answer());
        look_up("box").answered();
        assert!(look_up("box").may_answer());
        assert!(!look_up("other").may_answer());
        let mark = look_up("box").answered.path.unwrap();
        let set_age = |age: Duration| {
            let file = std::fs::File::options().write(true).open(&mark).unwrap();
            file.set_modified(std::time::SystemTime::now() - age)
                .unwrap();
        };
        set_age(ANSWERED - DAY);
        assert!(look_up("box").may_answer());
        set_age(ANSWERED + DAY);
        assert!(!look_up("box").may_answer());
        look_up("box").answered();
        assert!(look_up("box").may_answer());
        look_up("box").did_not_answer();
        assert!(!look_up("box").may_answer());
        assert!(look_up("box").is_blocked());
        look_up("box").answered();
        assert!(look_up("box").may_answer());
        assert!(!look_up("box").is_blocked());
        // Copies at the same time. The last one is right.
        let (one, two) = (look_up("busy"), look_up("busy"));
        one.did_not_answer();
        two.answered();
        assert!(look_up("busy").may_answer() && !look_up("busy").is_blocked());
        let later = look_up("busy");
        one.did_not_answer();
        assert!(!look_up("busy").may_answer() && look_up("busy").is_blocked());
        later.answered();
        assert!(look_up("busy").may_answer() && !look_up("busy").is_blocked());
        // Nothing is known without a cache.
        assert!(DataPort::default().may_answer());
    }

    #[test]
    fn only_a_remembered_server_gets_less_time() {
        let usual = Duration::from_millis(200);
        let wait = |remembered, round_trip: Option<u64>| {
            let port = DataPort {
                blocked: Mark {
                    counts: remembered,
                    ..Mark::default()
                },
                ..Default::default()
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
        let name = look_up(&path("linked"), "box").blocked.path.unwrap();
        let name = name.file_name().unwrap();
        std::fs::write(path("theirs").join(name), "kept").unwrap();
        symlink(path("theirs"), path("linked/syq/no-tcp")).unwrap();
        for port in [
            DataPort::default(),
            look_up(&path("file"), "box"),
            look_up(&path("linked"), "box"),
        ] {
            port.did_not_answer();
            port.answered();
            assert!(!port.is_blocked());
        }
        assert!(!look_up(&path("linked"), "box").is_blocked());
        let theirs: Vec<_> = std::fs::read_dir(path("theirs")).unwrap().collect();
        assert_eq!(theirs.len(), 1);
        // A directory that others can write to is not believed.
        look_up(&path("own"), "box").did_not_answer();
        let marks = path("own/syq/no-tcp");
        std::fs::set_permissions(&marks, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!look_up(&path("own"), "box").is_blocked());
        look_up(&path("own"), "box").did_not_answer();
        assert!(look_up(&path("own"), "box").is_blocked());
    }
}
