//! What copies remember of the way to a server, for the next ones.
//!
//! It is a small file for each server as it is reached from one network, in the
//! tuning memory (`directory`). A copy works without it. What is wrong by now costs
//! time only: every fact counts for a while, and a copy that finds something else
//! says so.
//!
//! **The data port.** A firewall that drops packets looks like a slow network. To be
//! sure, a copy waits for an answer much longer than one usually takes, and then sends
//! its data over SSH. Where that happened within the last day, a copy waits only as
//! long as an answer usually takes. So it still notices if the port has been opened. An
//! answer that comes later than that is for the next copy. A small copy would be over
//! by then. It waits that long only if an answer came before (`may_answer`). Otherwise
//! it goes over SSH soon, or at once if none came lately (`ControlLimits`).
//!
//! **UDP.** Some networks let only little of it through. A copy finds that out and
//! changes to TCP or SSH, but only after some slow seconds. So within a day, copies that
//! go the same way leave UDP out from the start.

use crate::state_file::{
    open_private_dir, read_private_at, write_atomic_at, DirRule, Durability, FileRule, Publish,
};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs::File;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * HOUR.as_secs());

/// What an answer may take beyond a round trip over SSH on a busy machine.
const MARGIN: Duration = Duration::from_millis(20);

/// How long an answer of the data port is remembered. If none comes then, a small copy
/// waits in vain once. If this was forgotten too soon, one is slower than it could be.
const ANSWERED: Duration = Duration::from_secs(30 * DAY.as_secs());

/// More than one of these files ever takes.
const MOST_BYTES: usize = 16 << 10;
/// With more files than this, the oldest ones go.
const MOST_FILES: usize = 1000;

/// How long an answer usually takes at most.
pub(super) fn answer_time(round_trip: Duration) -> Duration {
    round_trip
        .saturating_add(round_trip / 2)
        .saturating_add(MARGIN)
}

/// Where the files are, unless the user has turned tuning's memory off.
fn directory() -> Option<PathBuf> {
    syq_tune::memory_path_in(crate::user_dirs::cache_dir)
}

/// Whether anything is remembered.
pub(crate) fn is_on() -> bool {
    directory().is_some()
}

/// Which way the data goes. A network may limit only one, and the ends may differ
/// in how TCP deals with loss.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Way {
    ToServer,
    FromServer,
}

/// When something was so, in seconds since 1970.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Moment(u64);

impl Moment {
    fn now() -> Self {
        Self(UNIX_EPOCH.elapsed().unwrap_or_default().as_secs())
    }

    /// Whether that is no longer ago than this. One in the future was noted before the
    /// clock was set back.
    fn is_within(self, time: Duration) -> bool {
        let age = Self::now().0.checked_sub(self.0);
        age.is_some_and(|age| age < time.as_secs())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Facts {
    /// When a data port last answered, over TCP or UDP. Not if none did later.
    #[serde(skip_serializing_if = "Option::is_none")]
    port_answered: Option<Moment>,
    /// When none did in the usual time.
    #[serde(skip_serializing_if = "Option::is_none")]
    port_silent: Option<Moment>,
    to_server: OneWay,
    from_server: OneWay,
}

/// Of the data that goes one way.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct OneWay {
    /// When UDP was slower than something else, or faster.
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_was_slower: Option<Moment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_was_faster: Option<Moment>,
}

/// What is remembered of one server, as it is reached from one network. The default is
/// nothing, and forgets everything.
#[derive(Clone, Debug, Default)]
pub(crate) struct Memory {
    place: Option<PathBuf>,
    /// As it was looked up.
    facts: Facts,
}

impl Memory {
    /// The server that SSH reaches as `host` at `port`, with data `ports`, at the
    /// `addresses` it says it has. It sees this machine at `client`, which tells one
    /// network from another, even if both give this machine the same address.
    pub(super) fn of_server<'a>(
        host: &str,
        port: Option<u16>,
        ports: (u16, u16),
        addresses: impl Iterator<Item = &'a str>,
        client: Option<IpAddr>,
    ) -> Self {
        let mut addresses: Vec<_> = addresses.collect();
        addresses.sort_unstable();
        addresses.dedup();
        let client = client.map(network);
        let of = format!("server {host:?} {port:?} {ports:?} {addresses:?} {client:?}");
        Self::look_up(directory(), &of)
    }

    /// One link of an explicit path. It is remembered only for this ordered pair of
    /// neighbours, apart from copies with connections of their own.
    pub(crate) fn of_link(sender: &std::net::TcpStream, link: &[u8; 32]) -> Self {
        let (Ok(here), Ok(peer)) = (sender.local_addr(), sender.peer_addr()) else {
            return Self::default();
        };
        let of = format!("link {link:?} {} {}", network(here.ip()), peer.ip());
        Self::look_up(directory(), &of)
    }

    fn look_up(directory: Option<PathBuf>, of: &str) -> Self {
        let Some(directory) = directory else {
            return Self::default();
        };
        let name = &blake3::hash(of.as_bytes()).to_hex()[..32];
        let place = directory.join(name);
        Self {
            facts: read(&place).unwrap_or_default(),
            place: Some(place),
        }
    }

    #[cfg(test)]
    pub(super) fn for_test(directory: &Path, of: &str) -> Self {
        Self::look_up(Some(directory.to_owned()), of)
    }

    /// Change what is remembered, as it is by now. Another copy may do so at the same
    /// time. What gets lost then is noted the next time. Returns whether it is there.
    fn note(&self, change: impl FnOnce(&mut Facts)) -> bool {
        let Some(place) = &self.place else {
            return false;
        };
        let before = read(place);
        let mut facts = before.clone().unwrap_or_default();
        change(&mut facts);
        if before.unwrap_or_default() == facts {
            return true;
        }
        write(place, &facts).is_some()
    }

    /// Whether no data port answered within the last day.
    pub(super) fn is_port_blocked(&self) -> bool {
        self.facts.port_silent.is_some_and(|it| it.is_within(DAY))
    }

    /// Whether an answer is likely, as one came before. Or that is not known here, as
    /// nothing is remembered.
    pub(super) fn may_port_answer(&self) -> bool {
        let answered = self.facts.port_answered;
        self.place.is_none() || answered.is_some_and(|it| it.is_within(ANSWERED))
    }

    /// How long to wait for an answer: `usual`, or less if none came last time.
    pub(super) fn wait_for_port(&self, round_trip: Option<Duration>, usual: Duration) -> Duration {
        match round_trip {
            Some(time) if self.is_port_blocked() => answer_time(time).min(usual),
            _ => usual,
        }
    }

    /// An address accepted a connection, or answered over UDP.
    pub(super) fn port_answered(&self) {
        self.note(|facts| {
            // Not with every copy.
            if !facts.port_answered.is_some_and(|it| it.is_within(DAY)) {
                facts.port_answered = Some(Moment::now());
            }
            facts.port_silent = None;
        });
    }

    /// No address did in the usual time.
    pub(super) fn port_did_not_answer(&self) {
        self.note(|facts| {
            facts.port_silent = Some(Moment::now());
            facts.port_answered = None;
        });
    }

    /// What it tells of data that goes this `way`.
    pub(super) fn going(&self, way: Way) -> UdpMemory {
        UdpMemory {
            memory: self.clone(),
            way,
        }
    }

    /// The same for an explicit path, whose links have one direction each.
    pub(crate) fn along(self) -> UdpMemory {
        self.going(Way::ToServer)
    }
}

/// How UDP did beside the other ways to the same server, in one direction.
#[derive(Clone, Debug)]
pub(crate) struct UdpMemory {
    memory: Memory,
    way: Way,
}

impl Default for UdpMemory {
    fn default() -> Self {
        Memory::default().along()
    }
}

impl UdpMemory {
    fn facts(&self) -> &OneWay {
        match self.way {
            Way::ToServer => &self.memory.facts.to_server,
            Way::FromServer => &self.memory.facts.from_server,
        }
    }

    fn note(&self, change: impl FnOnce(&mut OneWay)) -> bool {
        self.memory.note(|facts| {
            change(match self.way {
                Way::ToServer => &mut facts.to_server,
                Way::FromServer => &mut facts.from_server,
            })
        })
    }

    pub(crate) fn was_slower(&self) -> bool {
        self.facts()
            .udp_was_slower
            .is_some_and(|it| it.is_within(DAY))
    }

    pub(crate) fn was_faster(&self) -> bool {
        self.facts()
            .udp_was_faster
            .is_some_and(|it| it.is_within(DAY))
    }

    /// Returns whether later copies will know.
    pub(crate) fn note_slower(&self) -> bool {
        self.note(|it| (it.udp_was_slower, it.udp_was_faster) = (Some(Moment::now()), None))
    }

    pub(crate) fn note_faster(&self) {
        self.note(|it| (it.udp_was_slower, it.udp_was_faster) = (None, Some(Moment::now())));
    }

    pub(crate) fn forget(&self) {
        self.note(|it| (it.udp_was_slower, it.udp_was_faster) = (None, None));
    }
}

/// The second half of an IPv6 address may change every day.
fn network(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits() >> 64 << 64).into(),
        address => address,
    }
}

/// The directory of these files, if only this user can change what is in it.
fn open_directory(directory: &Path, create: bool) -> Option<File> {
    let rule = if create {
        // Like the other caches here.
        let caches = directory.parent()?;
        std::fs::create_dir_all(caches.parent()?).ok()?;
        open_private_dir(caches, "cache directory", true, DirRule::Tighten).ok()??;
        DirRule::Tighten
    } else {
        DirRule::NoGroupOther
    };
    open_private_dir(directory, "tuning memory", create, rule).ok()?
}

fn read(place: &Path) -> Option<Facts> {
    let directory = open_directory(place.parent()?, false)?;
    let (name, rule) = (place.file_name()?, FileRule::NoGroupOther);
    let text = read_private_at(&directory, name, "tuning memory", MOST_BYTES, rule).ok()??;
    // What an earlier version wrote may not make sense here.
    serde_json::from_slice(&text).ok()
}

fn write(place: &Path, facts: &Facts) -> Option<()> {
    let directory = open_directory(place.parent()?, true)?;
    let name = place.file_name()?;
    let is_new = place.symlink_metadata().is_err();
    let text = serde_json::to_vec(facts).ok()?;
    let (publish, durability) = (Publish::Replace, Durability::RenameOnly);
    write_atomic_at(&directory, name, &text, 0o600, publish, durability).ok()?;
    if is_new {
        make_room(place.parent()?, name);
    }
    Some(())
}

/// If there are too many files, remove a tenth of them, the oldest ones, but not the
/// one that has been `added`.
fn make_room(directory: &Path, added: &OsStr) {
    let Ok(files) = std::fs::read_dir(directory) else {
        return;
    };
    let files: Vec<_> = files.flatten().collect();
    if files.len() <= MOST_FILES {
        return;
    }
    let mut files: Vec<_> = files
        .into_iter()
        .filter(|file| file.file_name() != added)
        .map(|file| {
            let changed = file.metadata().and_then(|it| it.modified());
            (changed.unwrap_or(SystemTime::UNIX_EPOCH), file.path())
        })
        .collect();
    files.sort_unstable();
    for (_, file) in &files[..MOST_FILES / 10] {
        let _ = std::fs::remove_file(file);
    }
}

/// Forget all of them.
pub(crate) fn clear() -> std::io::Result<()> {
    let Some(directory) = directory() else {
        return Ok(());
    };
    match std::fs::remove_dir_all(directory) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As if what is remembered of it had been noted so much earlier or later.
    fn shift(of: &Memory, seconds: i64) {
        let place = of.place.as_ref().unwrap();
        let mut facts = read(place).unwrap();
        let (to, from) = (&mut facts.to_server, &mut facts.from_server);
        let moments = [
            &mut facts.port_answered,
            &mut facts.port_silent,
            &mut to.udp_was_slower,
            &mut to.udp_was_faster,
            &mut from.udp_was_slower,
            &mut from.udp_was_faster,
        ];
        for moment in moments.into_iter().flatten() {
            moment.0 = moment.0.checked_add_signed(seconds).unwrap();
        }
        write(place, &facts).unwrap();
    }

    const fn seconds(time: Duration) -> i64 {
        time.as_secs() as i64
    }

    #[test]
    fn a_blocked_port_is_remembered_for_a_day_or_until_it_answers() {
        let cache = crate::test_support::tempdir().unwrap();
        // It makes the directories that it needs.
        let directory = cache.path().join("cache/syq/tuning.memory");
        let look_up = || Memory::for_test(&directory, "box");
        let first = look_up();
        assert!(!first.is_port_blocked());
        first.port_did_not_answer();
        assert!(look_up().is_port_blocked());
        assert!(!Memory::for_test(&directory, "other").is_port_blocked());
        shift(&look_up(), -seconds(DAY - HOUR));
        assert!(look_up().is_port_blocked());
        shift(&look_up(), -2 * seconds(HOUR));
        assert!(!look_up().is_port_blocked());
        look_up().port_did_not_answer();
        // The clock was set back since. The next answer still counts.
        shift(&look_up(), seconds(HOUR));
        assert!(!look_up().is_port_blocked());
        look_up().port_answered();
        assert!(look_up().may_port_answer() && !look_up().is_port_blocked());
    }

    #[test]
    fn an_answer_is_likely_once_one_came() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = |of: &str| Memory::for_test(cache.path(), of);
        assert!(!look_up("box").may_port_answer());
        look_up("box").port_answered();
        assert!(look_up("box").may_port_answer());
        assert!(!look_up("other").may_port_answer());
        shift(&look_up("box"), -seconds(ANSWERED - DAY));
        assert!(look_up("box").may_port_answer());
        // Every now and then it is noted again.
        look_up("box").port_answered();
        shift(&look_up("box"), -seconds(ANSWERED - DAY));
        assert!(look_up("box").may_port_answer());
        shift(&look_up("box"), -2 * seconds(DAY));
        assert!(!look_up("box").may_port_answer());
        look_up("box").port_answered();
        look_up("box").port_did_not_answer();
        assert!(!look_up("box").may_port_answer() && look_up("box").is_port_blocked());
        // Copies at the same time. The last one is right.
        let (one, two) = (look_up("busy"), look_up("busy"));
        one.port_did_not_answer();
        two.port_answered();
        assert!(look_up("busy").may_port_answer() && !look_up("busy").is_port_blocked());
        // Without a memory, that is not known.
        let nothing = Memory::default();
        nothing.port_did_not_answer();
        assert!(nothing.may_port_answer() && !nothing.is_port_blocked());
    }

    #[test]
    fn a_copy_waits_less_for_a_port_that_did_not_answer() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = || Memory::for_test(cache.path(), "box");
        let (round_trip, usual) = (Duration::from_millis(100), Duration::from_secs(1));
        assert_eq!(look_up().wait_for_port(Some(round_trip), usual), usual);
        look_up().port_did_not_answer();
        let less = look_up().wait_for_port(Some(round_trip), usual);
        assert_eq!(less, Duration::from_millis(170));
        assert_eq!(look_up().wait_for_port(None, usual), usual);
        let long = look_up().wait_for_port(Some(usual), usual);
        assert_eq!(long, usual);
    }

    #[test]
    fn udp_is_remembered_for_each_way() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = |way| Memory::for_test(cache.path(), "box").going(way);
        let (to, from) = (|| look_up(Way::ToServer), || look_up(Way::FromServer));
        assert!(!to().was_slower());
        assert!(to().note_slower());
        assert!(to().was_slower() && !to().was_faster());
        assert!(!from().was_slower());
        from().note_faster();
        assert!(from().was_faster() && !from().was_slower());
        // The last one counts.
        assert!(from().note_slower());
        assert!(from().was_slower() && !from().was_faster());
        to().forget();
        assert!(!to().was_slower() && from().was_slower());
        shift(&from().memory, -seconds(DAY));
        assert!(!from().was_slower());
        // It is one memory with what else is known of the server.
        Memory::for_test(cache.path(), "box").port_answered();
        assert!(Memory::for_test(cache.path(), "box").may_port_answer());
        assert_eq!(std::fs::read_dir(cache.path()).unwrap().count(), 1);
        // Nothing can be remembered without a place for it.
        assert!(!UdpMemory::default().note_slower());
    }

    #[test]
    fn a_server_is_told_from_others_and_from_another_network() {
        let of = |port, ports, addresses: &[&str], client: &str| {
            let client = Some(client.parse().unwrap());
            let addresses = addresses.iter().copied();
            Memory::of_server("box", port, ports, addresses, client).place
        };
        let (ports, addresses) = ((47_600, 47_699), ["10.0.0.7", "2001:db8::7"]);
        let known = of(None, ports, &addresses, "198.51.100.4");
        assert!(known.is_some());
        let reversed = ["2001:db8::7", "10.0.0.7"];
        assert_eq!(of(None, ports, &reversed, "198.51.100.4"), known);
        for other in [
            of(Some(22), ports, &addresses, "198.51.100.4"),
            of(None, (50_000, 50_010), &addresses, "198.51.100.4"),
            of(None, ports, &["10.0.0.8"], "198.51.100.4"),
            of(None, ports, &addresses, "198.51.100.5"),
        ] {
            assert_ne!(other, known);
        }
        // The same network the next day, and another one.
        let home = of(None, ports, &addresses, "2001:db8:0:1:2:3:4:5");
        assert_eq!(of(None, ports, &addresses, "2001:db8:0:1:6:7:8:9"), home);
        assert_ne!(of(None, ports, &addresses, "2001:db8:0:2:2:3:4:5"), home);
    }

    #[test]
    fn a_damaged_or_foreign_file_is_replaced() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = || Memory::for_test(cache.path(), "box");
        look_up().port_did_not_answer();
        let place = look_up().place.unwrap();
        std::fs::write(&place, b"{\"port_silent\":").unwrap();
        assert!(!look_up().is_port_blocked());
        look_up().port_did_not_answer();
        assert!(look_up().is_port_blocked());
        // From a version that knows more.
        let more = format!(
            "{{\"port_silent\":{},\"weather\":\"fine\"}}",
            Moment::now().0
        );
        std::fs::write(&place, more).unwrap();
        assert!(look_up().is_port_blocked());
        // Nobody else may have written it.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert!(!look_up().is_port_blocked());
    }

    #[test]
    fn the_oldest_files_make_room() {
        let cache = crate::test_support::tempdir().unwrap();
        for n in 0..MOST_FILES {
            let file = cache.path().join(format!("old-{n}"));
            std::fs::write(&file, b"{}").unwrap();
            let changed = SystemTime::now() - Duration::from_secs(10_000 - n as u64);
            let file = File::options().write(true).open(&file).unwrap();
            file.set_modified(changed).unwrap();
        }
        Memory::for_test(cache.path(), "box").port_answered();
        let left = std::fs::read_dir(cache.path()).unwrap().count();
        assert_eq!(left, MOST_FILES + 1 - MOST_FILES / 10);
        assert!(Memory::for_test(cache.path(), "box").may_port_answer());
        let is_there = |n: usize| cache.path().join(format!("old-{n}")).exists();
        assert!(!is_there(MOST_FILES / 10 - 1) && is_there(MOST_FILES / 10));
    }
}
