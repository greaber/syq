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
//! **The server's addresses.** It may have some that lead nowhere from here, such as its
//! address in a private network. To be sure, a copy waits for these as well once another
//! one has answered. Later ones do not wait for them again. But they still ask, and one
//! that gets an answer after all says so, even if it has gone on without.
//!
//! **UDP.** Some networks let only little of it through. A copy finds that out and
//! changes to TCP or SSH, but only after some slow seconds. So within a day, copies that
//! go the same way leave UDP out from the start.

use crate::state_file::{
    is_own_temp_name, open_private_dir, read_private_at, write_atomic_at, DirRule, Durability,
    FileRule, Publish,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use syq_proto::udp::{takes_as_long, Route, Speed};

const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * HOUR.as_secs());

/// What an answer may take beyond a round trip over SSH on a busy machine.
const MARGIN: Duration = Duration::from_millis(20);

/// How long an answer of the data port is remembered. If none comes then, a small copy
/// waits in vain once. If this was forgotten too soon, one is slower than it could be.
const ANSWERED: Duration = Duration::from_secs(30 * DAY.as_secs());

/// How long a copy does not wait for an address of the server that did not answer. If it does
/// by then, the first copy still running as the answer comes notes that.
const SILENT: Duration = ANSWERED;

/// How long a copy begins as fast as an earlier one went on. If the path is slower by then,
/// it carries too much for a round trip or two.
const FAST_FOR: Duration = HOUR;

/// How long a copy sends its data over UDP without asking whether that gets through, once
/// it did for an earlier copy. Asking takes a round trip. If it no longer does, that takes the
/// copy about two round trips more than asking would have.
const GETS_THROUGH_FOR: Duration = DAY;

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

/// Where the files are.
#[derive(Clone, Debug)]
struct Directory {
    path: PathBuf,
    /// It is in syq's own cache directory. If not, the user has chosen a place for it, and
    /// what else is there is none of our business.
    in_cache: bool,
}

impl Directory {
    /// None if the user has turned tuning's memory off.
    fn find() -> Option<Self> {
        Some(Self {
            path: syq_tune::memory_path_in(crate::user_dirs::cache_dir)?,
            in_cache: std::env::var_os("SYQ_TUNING_CACHE").is_none(),
        })
    }

    /// Open it, if only this user can change what is in it. None if it is not there and is
    /// not to be `created`.
    fn open(&self, create: bool) -> Result<Option<File>> {
        let mut rule = DirRule::NoGroupOther;
        if create {
            let parent = self.path.parent().context("no place for it")?;
            if self.in_cache {
                // Like the other caches here.
                std::fs::create_dir_all(parent.parent().context("no cache directory")?)?;
                open_private_dir(parent, "cache directory", true, DirRule::Tighten)?;
                rule = DirRule::Tighten;
            } else if !parent.as_os_str().is_empty() {
                let mut missing = std::fs::DirBuilder::new();
                missing.recursive(true).mode(0o700).create(parent)?;
            }
        }
        open_private_dir(&self.path, "tuning memory", create, rule)
    }

    /// The names of our files there, of which nobody else has any.
    fn files(&self) -> Result<Vec<OsString>> {
        self.names(is_name)
    }

    fn names(&self, which: impl Fn(&OsStr) -> bool) -> Result<Vec<OsString>> {
        let names = std::fs::read_dir(&self.path)?.map(|file| Ok(file?.file_name()));
        let names = names.collect::<Result<Vec<_>>>()?;
        Ok(names.into_iter().filter(|name| which(name)).collect())
    }
}

/// How the name of a file begins. Others may name theirs by such digits, too.
const PREFIX: &str = "syq-";
/// What follows is a part of a hash, in so many hexadecimal digits.
const DIGITS: usize = 32;

/// Whether `name` is one that we give a file.
fn is_name(name: &OsStr) -> bool {
    let is_digit = |it: &u8| matches!(it, b'0'..=b'9' | b'a'..=b'f');
    let digits = name.as_bytes().strip_prefix(PREFIX.as_bytes());
    digits.is_some_and(|digits| digits.len() == DIGITS && digits.iter().all(is_digit))
}

/// Whether it is the new version of one that is being written, or was as a copy was killed.
fn is_unfinished(name: &OsStr) -> bool {
    name.as_bytes().starts_with(b".syq-tmp-") && is_own_temp_name(name)
}

/// Whether anything is remembered.
pub(crate) fn is_on() -> bool {
    Directory::find().is_some()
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
    /// When a copy ended before that, and had waited for an answer. It may be just slow.
    #[serde(skip_serializing_if = "Option::is_none")]
    port_late: Option<Moment>,
    /// The addresses that did not answer where another one did, and when (`Place::sign`).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    silent: BTreeMap<String, Moment>,
    /// Where UDP last got through.
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_route: Option<UdpRoute>,
    /// When there was no answer over UDP, although TCP got through. Not if one came later.
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_silent: Option<Moment>,
    /// When the server was near, whatever network it was reached from (`Memory::of_name`).
    #[serde(skip_serializing_if = "Option::is_none")]
    near: Option<Moment>,
    /// The same of one that is far away, if its data comes over UDP.
    #[serde(skip_serializing_if = "Option::is_none")]
    afar: Option<Afar>,
    to_server: OneWay,
    from_server: OneWay,
}

impl Facts {
    fn port_answered(&mut self) {
        // Not with every copy.
        if !self.port_answered.is_some_and(|it| it.is_within(DAY)) {
            self.port_answered = Some(Moment::now());
        }
        (self.port_silent, self.port_late) = (None, None);
    }
}

/// When data from a server far away came over UDP, or could have.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Afar {
    at: Moment,
    /// Not much of it is on the way at once, so that it comes as soon over the login.
    thin: bool,
}

/// `syq_proto::udp::Route`, and when it was the one that data took.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct UdpRoute {
    at: Moment,
    /// It stands for the address and does not tell it (`Place::sign`).
    address: String,
    round_trip_us: u64,
    segment: usize,
    guarded: bool,
    /// The same address accepts TCP connections.
    tcp: bool,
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
    /// How fast UDP can begin.
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_speed: Option<UdpSpeed>,
}

/// `syq_proto::udp::Speed`, and when it was so.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct UdpSpeed {
    at: Moment,
    bytes_per_second: u64,
    /// `Speed::proven`
    proven: u64,
    round_trip_us: u64,
    smooth: bool,
}

impl UdpSpeed {
    fn new(speed: Speed) -> Self {
        Self {
            at: Moment::now(),
            bytes_per_second: speed.rate as u64,
            proven: speed.proven as u64,
            round_trip_us: speed.round_trip.as_micros() as u64,
            smooth: speed.smooth,
        }
    }

    fn get(&self) -> Option<Speed> {
        self.at.is_within(FAST_FOR).then(|| Speed {
            rate: self.bytes_per_second as f64,
            proven: self.proven as f64,
            round_trip: Duration::from_micros(self.round_trip_us),
            smooth: self.smooth,
        })
    }

    /// Whether this one says nothing new after another one that is still young.
    fn repeats(&self, earlier: &Self) -> bool {
        let is_close = |now: u64, before: u64| now.abs_diff(before) <= before / 4;
        let Some(before) = earlier.get() else {
            return false;
        };
        is_close(self.bytes_per_second, earlier.bytes_per_second)
            && is_close(self.proven, earlier.proven)
            && (self.proven < self.bytes_per_second) == (earlier.proven < earlier.bytes_per_second)
            && before.is_of(Duration::from_micros(self.round_trip_us))
            && self.smooth == earlier.smooth
            && earlier.at.is_within(FAST_FOR / 4)
    }
}

impl UdpRoute {
    /// Whether this one says nothing new after another one that is still young.
    fn repeats(&self, earlier: &Self) -> bool {
        let time = |it: &Self| Duration::from_micros(it.round_trip_us);
        let what = |it: &Self| (it.address.clone(), it.segment, it.guarded, it.tcp);
        what(self) == what(earlier)
            && takes_as_long(time(self), time(earlier))
            && earlier.at.is_within(GETS_THROUGH_FOR / 4)
    }
}

/// What is remembered of one server, as it is reached from one network. The default is
/// nothing, and forgets everything.
#[derive(Clone, Debug, Default)]
pub(crate) struct Memory {
    place: Option<Place>,
    /// Whether it is known through which network. If not, a port that did not answer there
    /// only means a shorter wait here, but UDP would be left out for a day.
    tells_networks: bool,
    /// As it was looked up.
    facts: Facts,
}

#[derive(Clone, Debug)]
struct Place {
    directory: Directory,
    name: OsString,
    /// Nobody can tell it from the name.
    key: [u8; 32],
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
        Self {
            tells_networks: client.is_some(),
            ..Self::look_up(Directory::find(), &of)
        }
    }

    /// One link of an explicit path. It is remembered only for this ordered pair of
    /// neighbours, apart from copies with connections of their own.
    pub(crate) fn of_link(sender: &std::net::TcpStream, link: &[u8; 32]) -> Self {
        let (Ok(here), Ok(peer)) = (sender.local_addr(), sender.peer_addr()) else {
            return Self::default();
        };
        let (here, peer) = (network(here.ip()), peer.ip().to_canonical());
        let of = format!("link {link:?} {here} {peer}");
        Self::look_up(Directory::find(), &of)
    }

    fn look_up(directory: Option<Directory>, of: &str) -> Self {
        let Some(directory) = directory else {
            return Self::default();
        };
        let digits = &blake3::hash(of.as_bytes()).to_hex()[..DIGITS];
        let name = format!("{PREFIX}{digits}").into();
        let key = blake3::derive_key("syq tuning memory addresses", of.as_bytes());
        let place = Place {
            directory,
            name,
            key,
        };
        Self {
            facts: place.read().unwrap_or_default(),
            place: Some(place),
            tells_networks: true,
        }
    }

    /// With this as the cache directory of the user.
    #[cfg(test)]
    pub(super) fn for_test(cache: &std::path::Path, of: &str) -> Self {
        Self::look_up(Some(Directory::for_test(cache)), of)
    }

    /// Change what is remembered, as it is by now. Another copy may do so at the same
    /// time. What gets lost then is found out and noted again. Returns whether it is there.
    fn note(&self, change: impl FnOnce(&mut Facts)) -> bool {
        let Some(place) = &self.place else {
            return false;
        };
        // Late answers come while the copy goes on.
        static NOTING: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _noting = NOTING.lock().unwrap();
        let before = place.read();
        let mut facts = before.clone().unwrap_or_default();
        change(&mut facts);
        if before.unwrap_or_default() == facts {
            return true;
        }
        place.write(&facts).is_ok()
    }

    /// Only how far the server was that `rsh` reaches as `host` at `port`. That is known
    /// before the server has said anything, but not from which network.
    pub(super) fn of_name(host: &str, port: Option<u16>, rsh: &[String]) -> Self {
        Self::look_up(Directory::find(), &named(host, port, rsh))
    }

    pub(super) fn was_near(&self) -> bool {
        self.facts.near.is_some_and(|it| it.is_within(DAY))
    }

    pub(super) fn note_near(&self, is_near: bool) {
        // Not with every copy.
        if self.was_near() != is_near {
            self.note(|facts| facts.near = is_near.then(Moment::now));
        }
    }

    /// Whether data comes sooner over UDP than over the login, which starts slowly.
    pub(super) fn is_sooner_over_udp(&self) -> bool {
        let known = self.facts.afar.filter(|it| it.at.is_within(DAY));
        known.is_some_and(|it| !it.thin)
    }

    /// The server is far away and data can come over UDP if `it_can`, and on a line that is
    /// `thin` or not if this copy could tell.
    pub(super) fn note_udp_from_afar(&self, it_can: bool, thin: Option<bool>) {
        let known = self.facts.afar.filter(|it| it.at.is_within(DAY));
        let now = it_can.then(|| Afar {
            at: Moment::now(),
            thin: thin.or(known.map(|it| it.thin)).unwrap_or(false),
        });
        // Not with every copy.
        if known.map(|it| it.thin) != now.map(|it| it.thin) {
            self.note(|facts| facts.afar = now);
        }
    }

    /// Whether a download ended so lately that the login still sends as much at once as it did
    /// then. TCP usually begins anew after a pause, which on Linux has to be longer than a
    /// fifth of a second and a round trip.
    pub(super) fn was_just_used(&self) -> bool {
        let used = self.place.as_ref();
        let used = used.map(|place| place.path().symlink_metadata());
        let used = used.and_then(|file| file.ok()?.modified().ok()?.elapsed().ok());
        used.is_some_and(|ago| ago < Duration::from_millis(200))
    }

    /// Remember that, if anything is remembered of this server.
    pub(super) fn note_use(&self) {
        let Some(place) = &self.place else { return };
        let directory = place.directory.open(false).ok().flatten();
        let name = std::ffi::CString::new(place.name.as_bytes());
        if let (Some(directory), Ok(name)) = (directory, name) {
            use std::os::fd::AsRawFd;
            let nofollow = libc::AT_SYMLINK_NOFOLLOW;
            // SAFETY: both outlive the call, and no times mean now. It fails if there is none.
            unsafe {
                libc::utimensat(
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    std::ptr::null(),
                    nofollow,
                )
            };
        }
    }

    /// Whether no data port answered within the last day.
    pub(super) fn is_port_blocked(&self) -> bool {
        self.facts.port_silent.is_some_and(|it| it.is_within(DAY))
    }

    /// Whether an answer within the last day came too late for a copy, if at all.
    pub(super) fn is_port_late(&self) -> bool {
        self.facts.port_late.is_some_and(|it| it.is_within(DAY))
    }

    pub(super) fn port_was_late(&self) {
        // Not with every copy.
        if !self.is_port_late() {
            self.note(|facts| facts.port_late = Some(Moment::now()));
        }
    }

    /// Whether UDP did not get through within the last day where TCP did.
    pub(super) fn is_udp_blocked(&self) -> bool {
        self.facts.udp_silent.is_some_and(|it| it.is_within(DAY))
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
        self.note(Facts::port_answered);
    }

    /// No address did in the usual time.
    pub(super) fn port_did_not_answer(&self) {
        self.note(|facts| {
            facts.port_silent = Some(Moment::now());
            facts.port_answered = None;
        });
    }

    /// Whether this address did not answer lately where another one did.
    pub(super) fn is_silent(&self, address: IpAddr) -> bool {
        let place = self.place.as_ref();
        let at = place.and_then(|place| self.facts.silent.get(&place.sign(address)));
        at.is_some_and(|at| at.is_within(SILENT))
    }

    /// Which of the server's addresses answered, and which did not in the usual time although
    /// another one did.
    pub(super) fn note_answers(&self, answered: &[IpAddr], silent: &[IpAddr]) {
        // Not with every copy.
        if answered.iter().any(|it| self.is_silent(*it))
            || silent.iter().any(|it| !self.is_silent(*it))
        {
            self.note_silent(answered, silent);
        }
    }

    /// This one did, but only after the copy had gone on. Another copy may have noted since
    /// that it did not.
    pub(super) fn address_answered(&self, address: IpAddr) {
        self.note_silent(&[address], &[]);
    }

    fn note_silent(&self, answered: &[IpAddr], silent: &[IpAddr]) {
        let Some(place) = &self.place else {
            return;
        };
        self.note(|facts| {
            facts.silent.retain(|_, at| at.is_within(SILENT));
            for address in answered {
                facts.silent.remove(&place.sign(*address));
            }
            for address in silent {
                facts.silent.insert(place.sign(*address), Moment::now());
            }
        });
    }

    /// For `-vv`: what still counts, and the file that says so. Of UDP only if data could go
    /// over it, this `way`.
    fn describe(&self, way: Option<Way>) -> Option<String> {
        let path = self.place.as_ref()?.path();
        let mut found = Vec::new();
        let mut add = |at: Option<Moment>, counts_for, what: &str| {
            if let Some(at) = at.filter(|at| at.is_within(counts_for)) {
                let ago = Moment::now().0.saturating_sub(at.0);
                found.push(format!("{what} {} ago", crate::progress::ago(ago)));
            }
        };
        let facts = &self.facts;
        add(facts.port_answered, ANSWERED, "its data port answered");
        let what = "its data port did not answer in time";
        add(facts.port_silent, DAY, what);
        let what = "a copy ended before its data port answered,";
        add(facts.port_late, DAY, what);
        let silent = facts.silent.values().filter(|at| at.is_within(SILENT));
        let count = silent.clone().count();
        let latest = if count == 1 { "" } else { ", the latest" };
        let what = format!("{count} of its addresses did not answer{latest}");
        add(silent.max_by_key(|at| at.0).copied(), SILENT, &what);
        if let Some(way) = way {
            let is_thin = facts.afar.is_some_and(|it| it.thin);
            let line = if is_thin {
                " on a line that holds little data"
            } else {
                ""
            };
            let what = format!("a round trip took 8 ms or more, and UDP got through{line},");
            add(facts.afar.map(|it| it.at), DAY, &what);

            let udp = self.going(way);
            let (facts, one_way) = (&udp.memory.facts, udp.facts());
            let route = facts.udp_route.as_ref();
            add(route.map(|it| it.at), GETS_THROUGH_FOR, "UDP got through");
            add(facts.udp_silent, DAY, "UDP did not get through");
            let what = "UDP was slower than another way";
            add(one_way.udp_was_slower, DAY, what);
            let what = "UDP was faster than another way";
            add(one_way.udp_was_faster, DAY, what);
            if let Some(speed) = one_way.udp_speed {
                let rate = crate::progress::human(speed.bytes_per_second);
                let what = format!("data could begin to go at {rate}/s over UDP");
                add(Some(speed.at), FAST_FOR, &what);
            }
        }
        (!found.is_empty()).then(|| format!("{} ({path:?})", found.join("; ")))
    }

    /// What it tells of data that goes this `way`.
    pub(super) fn going(&self, way: Way) -> UdpMemory {
        let memory = self.tells_networks.then(|| self.clone());
        UdpMemory {
            memory: memory.unwrap_or_default(),
            way,
        }
    }

    /// The same for an explicit path, whose links have one direction each.
    pub(crate) fn along(self) -> UdpMemory {
        self.going(Way::ToServer)
    }
}

/// What a copy knew of a server as it began, for `-vv`.
#[derive(Clone, Debug, Default)]
pub(super) struct Known {
    /// The way of its data if that could go over UDP.
    pub(super) server: (Memory, Option<Way>),
    /// From `Memory::of_name`, if the copy looked. It is for data from the server.
    pub(super) name: Option<Memory>,
}

impl Known {
    pub(super) fn describe(&self) -> [Option<String>; 2] {
        let (server, way) = &self.server;
        let name = self.name.as_ref();
        let name = name.and_then(|it| it.describe(Some(Way::FromServer)));
        [server.describe(*way), name]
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
        Self {
            memory: Memory::default(),
            way: Way::ToServer,
        }
    }
}

impl UdpMemory {
    /// For `Known::server`.
    pub(super) fn known(&self) -> (Memory, Option<Way>) {
        (self.memory.clone(), Some(self.way))
    }

    /// What is remembered of the server's addresses, for TCP too.
    pub(super) fn of_addresses(&self) -> &Memory {
        &self.memory
    }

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

    /// Whether data is likely to go over UDP, as far as anything is known.
    pub(super) fn may_get_through(&self) -> bool {
        !self.was_slower() && !self.memory.is_udp_blocked()
    }

    /// An answer came over UDP.
    pub(super) fn answered(&self) {
        if self.memory.facts.udp_silent.is_some() {
            self.memory.note(|facts| facts.udp_silent = None);
        }
    }

    /// None did, although TCP got through.
    pub(super) fn did_not_answer(&self) {
        // Not with every copy.
        if !self.memory.is_udp_blocked() {
            let now = Some(Moment::now());
            self.memory.note(|facts| facts.udp_silent = now);
        }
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

    /// Which of these `addresses` data went to over UDP lately, and whether TCP gets there
    /// as well.
    pub(super) fn route(&self, addresses: &[SocketAddr]) -> Option<(Route, bool)> {
        let known = self.memory.facts.udp_route.as_ref()?;
        let place = self.memory.place.as_ref()?;
        let is_same = |to: &&SocketAddr| place.sign(to.ip()) == known.address;
        let address = addresses.iter().find(is_same)?;
        let route = Route {
            address: *address,
            round_trip: Duration::from_micros(known.round_trip_us),
            segment: known.segment,
            guarded: known.guarded,
        };
        // Somebody may have changed the file.
        let is_known = known.at.is_within(GETS_THROUGH_FOR) && Route::has_segment(route.segment);
        is_known.then_some((route, known.tcp))
    }

    /// Data has gone there, whose address accepts TCP connections as well if `tcp`. Not if one
    /// that the copy did not wait for has answered since, as that may be a better way.
    pub(super) fn note_route(&self, route: &Route, tcp: bool) {
        let Some(place) = &self.memory.place else {
            return;
        };
        let now = UdpRoute {
            at: Moment::now(),
            address: place.sign(route.address.ip()),
            round_trip_us: route.round_trip.as_micros() as u64,
            segment: route.segment,
            guarded: route.guarded,
            tcp,
        };
        let silent = self.memory.facts.silent.iter();
        let mut silent = silent.filter(|(_, at)| at.is_within(SILENT));
        self.memory.note(|facts| {
            facts.port_answered();
            facts.udp_silent = None;
            let is_final = silent.all(|(address, _)| facts.silent.contains_key(address));
            let is_known = |it: &UdpRoute| now.repeats(it);
            if is_final && !facts.udp_route.as_ref().is_some_and(is_known) {
                facts.udp_route = Some(now);
            }
        });
    }

    /// Data still goes there, as this `route` shows. That it does over TCP is as old as it
    /// was.
    pub(super) fn correct_route(&self, route: &Route) {
        let Some(place) = &self.memory.place else {
            return;
        };
        let address = place.sign(route.address.ip());
        self.memory.note(|facts| {
            // Another copy may have gone to another address meanwhile.
            let known = facts.udp_route.as_mut();
            if let Some(known) = known.filter(|known| known.address == address) {
                (known.segment, known.guarded) = (route.segment, route.guarded);
            }
        });
    }

    /// Nothing gets through there any more.
    pub(super) fn forget_route(&self) {
        self.memory.note(|facts| facts.udp_route = None);
    }

    /// How fast its data can begin to go.
    pub(super) fn speed(&self) -> Option<Speed> {
        self.facts().udp_speed.as_ref()?.get()
    }

    /// It would go on at this `speed` now.
    pub(super) fn note_speed(&self, speed: Speed) {
        self.note(|it| {
            let now = UdpSpeed::new(speed);
            let is_known = it.udp_speed.is_some_and(|before| {
                before.get().is_some_and(|it| it.outlasts(&speed)) || now.repeats(&before)
            });
            if !is_known {
                it.udp_speed = Some(now);
            }
        });
    }
}

/// What stands for the server that `rsh` reaches as `host` at `port`. Which keys it uses says
/// nothing of that, and a copy to an enrolled receiver has them in a new directory each time.
fn named(host: &str, port: Option<u16>, rsh: &[String]) -> String {
    const OF_KEYS: [&str; 6] = [
        "IdentityFile=",
        "IdentityAgent=",
        "CertificateFile=",
        "UserKnownHostsFile=",
        "GlobalKnownHostsFile=",
        "KnownHostsCommand=",
    ];
    let is_of_keys = |it: &&String| OF_KEYS.iter().any(|name| it.starts_with(name));
    let rsh: Vec<_> = rsh.iter().filter(|it| !is_of_keys(it)).collect();
    format!("name {host:?} {port:?} {rsh:?}")
}

/// The second half of an IPv6 address may change every day.
fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits() >> 64 << 64).into(),
        address => address,
    }
}

impl Place {
    fn read(&self) -> Option<Facts> {
        let directory = self.directory.open(false).ok()??;
        let (label, rule) = ("tuning memory", FileRule::NoGroupOther);
        let text = read_private_at(&directory, &self.name, label, MOST_BYTES, rule).ok()??;
        // What an earlier version wrote may not make sense here.
        serde_json::from_slice(&text).ok()
    }

    fn write(&self, facts: &Facts) -> Result<()> {
        let directory = self.directory.open(true)?.context("it is not there")?;
        if *facts == Facts::default() {
            return Ok(remove(&directory, &self.name)?);
        }
        let is_new = self.path().symlink_metadata().is_err();
        let text = serde_json::to_vec(facts)?;
        let (publish, durability) = (Publish::Replace, Durability::RenameOnly);
        write_atomic_at(&directory, &self.name, &text, 0o600, publish, durability)?;
        if is_new {
            self.make_room(&directory)?;
        }
        Ok(())
    }

    /// What stands for an `address` in this file. Whoever has only that cannot find out which
    /// it is.
    fn sign(&self, address: IpAddr) -> String {
        let digits = blake3::keyed_hash(&self.key, address.to_string().as_bytes());
        digits.to_hex()[..DIGITS / 2].into()
    }

    fn path(&self) -> PathBuf {
        self.directory.path.join(&self.name)
    }

    /// If there are too many files, remove a tenth of them, the oldest ones, but not this
    /// one.
    fn make_room(&self, directory: &File) -> Result<()> {
        let mut files = self.directory.files()?;
        if files.len() <= MOST_FILES {
            return Ok(());
        }
        files.retain(|name| *name != self.name);
        let changed = |name: &OsString| {
            let file = self.directory.path.join(name).symlink_metadata();
            file.and_then(|it| it.modified())
        };
        let files = files.into_iter();
        let mut files: Vec<_> = files
            .map(|name| (changed(&name).unwrap_or(SystemTime::UNIX_EPOCH), name))
            .collect();
        files.sort_unstable();
        for (_, name) in &files[..MOST_FILES / 10] {
            let _ = remove(directory, name);
        }
        Ok(())
    }
}

/// Forget all servers.
pub(crate) fn clear() -> Result<()> {
    Directory::find().map_or(Ok(()), |directory| directory.clear())
}

impl Directory {
    #[cfg(test)]
    fn for_test(cache: &std::path::Path) -> Self {
        Self {
            path: cache.join("syq/tuning.memory"),
            in_cache: true,
        }
    }

    /// Remove our files. What else is there stays, and so does the directory then.
    fn clear(&self) -> Result<()> {
        // As a copy would, make it private again if it is in our cache.
        let is_there = self.path.symlink_metadata().is_ok();
        let Some(directory) = self.open(self.in_cache && is_there)? else {
            return Ok(());
        };
        let mut result = Ok(());
        for name in self.names(|name| is_name(name) || is_unfinished(name))? {
            // If one cannot go, the others do all the same.
            result = remove(&directory, &name).and(result);
        }
        let _ = std::fs::remove_dir(&self.path);
        Ok(result?)
    }
}

/// Remove the file with this name in `directory`, wherever that is by now, if it is there.
fn remove(directory: &File, name: &OsStr) -> std::io::Result<()> {
    let name = CString::new(name.as_bytes())?;
    // SAFETY: a valid descriptor and a terminated name for the call.
    if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    match error.kind() {
        ErrorKind::NotFound => Ok(()),
        _ => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    /// As if what is remembered of it had been noted so much earlier or later.
    fn shift(of: &Memory, seconds: i64) {
        let place = of.place.as_ref().unwrap();
        let mut facts = place.read().unwrap();
        let (to, from) = (&mut facts.to_server, &mut facts.from_server);
        let moments = [
            &mut facts.port_answered,
            &mut facts.port_silent,
            &mut facts.port_late,
            &mut facts.udp_silent,
            &mut facts.near,
            &mut to.udp_was_slower,
            &mut to.udp_was_faster,
            &mut from.udp_was_slower,
            &mut from.udp_was_faster,
        ];
        let speeds = [&mut to.udp_speed, &mut from.udp_speed];
        let speeds = speeds.into_iter().flatten().map(|speed| &mut speed.at);
        let route = facts.udp_route.iter_mut().map(|route| &mut route.at);
        let silent = facts.silent.values_mut();
        let afar = facts.afar.iter_mut().map(|afar| &mut afar.at);
        let moments = moments.into_iter().flatten().chain(silent).chain(afar);
        for moment in moments.chain(speeds).chain(route) {
            moment.0 = moment.0.checked_add_signed(seconds).unwrap();
        }
        place.write(&facts).unwrap();
    }

    const fn seconds(time: Duration) -> i64 {
        time.as_secs() as i64
    }

    #[test]
    fn the_keys_of_a_login_do_not_make_another_server() {
        let named = |rsh: &[&str]| {
            let rsh: Vec<_> = rsh.iter().map(|it| it.to_string()).collect();
            named("box", Some(22), &rsh)
        };
        // As `remote_to_remote::ReceiverSsh` has it.
        let enrolled = |directory: &str| {
            let key = format!("IdentityFile={directory}/entry-key");
            let hosts = format!("GlobalKnownHostsFile=/etc/ssh/ssh_known_hosts {directory}/hosts");
            let command = format!("KnownHostsCommand=/usr/bin/env cat {directory}/hosts");
            named(&["ssh", "-o", &key, "-o", &hosts, "-o", &command])
        };
        assert_eq!(enrolled("/tmp/a"), enrolled("/tmp/b"));
        assert_ne!(named(&["ssh"]), named(&["ssh", "-J", "other"]));
        assert_ne!(
            named(&["ssh"]),
            named(&["ssh", "-o", "ProxyCommand=nc %h %p"])
        );
    }

    #[test]
    fn what_still_counts_is_told_with_its_age_and_file() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = |of| Memory::for_test(cache.path(), of);
        let describe = |of, way| look_up(of).describe(way).unwrap_or_default();
        let (to, from) = (Some(Way::ToServer), Some(Way::FromServer));
        assert_eq!(describe("box", to), "");
        look_up("box").port_answered();
        look_up("box").going(Way::ToServer).note_slower();
        shift(&look_up("box"), -3 * 60 * 60);
        look_up("box").going(Way::FromServer).note_faster();
        let path = look_up("box").place.unwrap().path();
        let answered = "its data port answered 3 h ago";
        let both = format!("{answered}; UDP was slower than another way 3 h ago ({path:?})");
        assert_eq!(describe("box", to), both);
        // Not for a copy that does without UDP.
        assert_eq!(describe("box", None), format!("{answered} ({path:?})"));
        let it = describe("box", from);
        assert!(
            !it.contains("slower") && it.contains("; UDP was faster"),
            "{it}"
        );
        shift(&look_up("box"), -seconds(DAY));
        let answered = format!("its data port answered 27 h ago ({path:?})");
        assert_eq!(describe("box", to), answered);

        let addresses = ["10.0.0.5", "10.0.0.6"].map(|it| it.parse().unwrap());
        look_up("two").note_answers(&[], &addresses);
        let it = describe("two", to);
        let two = "2 of its addresses did not answer, the latest ";
        assert!(it.starts_with(two), "{it}");
        look_up("far").note_udp_from_afar(true, Some(true));
        let it = describe("far", from);
        assert!(it.contains(" on a line that holds little data, "), "{it}");
        shift(&look_up("far"), -seconds(DAY));
        assert_eq!(describe("far", from), "");
    }

    #[test]
    fn a_silent_address_is_remembered_until_it_answers() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = || Memory::for_test(cache.path(), "box");
        let [private, public] = ["10.0.0.5", "203.0.113.5"].map(|it| it.parse().unwrap());
        look_up().note_answers(&[public], &[]);
        assert!(look_up().place.unwrap().read().is_none());
        look_up().note_answers(&[public], &[private]);
        assert!(look_up().is_silent(private) && !look_up().is_silent(public));
        let text = std::fs::read_to_string(look_up().place.unwrap().path()).unwrap();
        assert!(!text.contains("10.0.0.5"), "{text}");
        shift(&look_up(), -seconds(SILENT));
        assert!(!look_up().is_silent(private));
        let before = look_up();
        look_up().note_answers(&[public], &[private]);
        assert!(look_up().is_silent(private));
        look_up().note_answers(&[private], &[public]);
        assert!(!look_up().is_silent(private) && look_up().is_silent(public));
        // This one has not heard of that.
        assert!(!before.is_silent(public));
        before.address_answered(public);
        assert!(!look_up().is_silent(public));

        // UDP asks again after a copy that did not wait for one that has answered since.
        let here = SocketAddr::new(public, 1);
        let route = Route {
            address: here,
            round_trip: Duration::from_millis(50),
            segment: 1200,
            guarded: false,
        };
        let is_known = || look_up().going(Way::ToServer).route(&[here]).is_some();
        look_up().note_answers(&[public], &[private]);
        let copy = look_up().going(Way::ToServer);
        look_up().address_answered(private);
        copy.note_route(&route, true);
        assert!(!is_known());
        look_up().note_answers(&[public], &[private]);
        look_up().going(Way::ToServer).note_route(&route, true);
        assert!(is_known());
    }

    #[test]
    fn a_blocked_port_is_remembered_for_a_day_or_until_it_answers() {
        let cache = crate::test_support::tempdir().unwrap();
        // It makes the directories that it needs.
        let cache = cache.path().join("new/cache");
        let look_up = || Memory::for_test(&cache, "box");
        let first = look_up();
        assert!(!first.is_port_blocked());
        first.port_did_not_answer();
        assert!(look_up().is_port_blocked());
        assert!(!Memory::for_test(&cache, "other").is_port_blocked());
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
    fn udp_that_did_not_get_through_is_remembered_for_a_day_or_until_it_does() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = || Memory::for_test(cache.path(), "box");
        let to = || look_up().going(Way::ToServer);
        assert!(to().may_get_through());
        to().did_not_answer();
        // The other way goes through the same firewall.
        assert!(!to().may_get_through());
        assert!(!look_up().going(Way::FromServer).may_get_through());
        // TCP did.
        assert!(!look_up().is_port_blocked());
        shift(&look_up(), -seconds(DAY));
        assert!(to().may_get_through());
        to().did_not_answer();
        to().answered();
        assert!(to().may_get_through());
        // Nor is it likely where it was slower.
        assert!(to().note_slower());
        assert!(!to().may_get_through());
        assert!(look_up().going(Way::FromServer).may_get_through());
    }

    #[test]
    fn a_near_server_is_remembered_for_a_day_or_until_it_is_far() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = || Memory::for_test(cache.path(), "box");
        look_up().note_near(false);
        assert!(!look_up().was_near() && look_up().place.unwrap().read().is_none());
        look_up().note_near(true);
        assert!(look_up().was_near());
        shift(&look_up(), -seconds(DAY));
        assert!(!look_up().was_near());
        look_up().note_near(true);
        look_up().note_near(false);
        assert!(!look_up().was_near() && look_up().place.unwrap().read().is_none());
    }

    #[test]
    fn a_far_server_is_remembered_for_a_day_or_until_udp_has_no_head_start() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = || Memory::for_test(cache.path(), "box");
        look_up().note_udp_from_afar(false, None);
        assert!(!look_up().is_sooner_over_udp());
        assert!(look_up().place.unwrap().read().is_none());
        look_up().note_udp_from_afar(true, None);
        assert!(look_up().is_sooner_over_udp());
        // A small copy can't tell what a larger one found out.
        look_up().note_udp_from_afar(true, Some(true));
        look_up().note_udp_from_afar(true, None);
        assert!(!look_up().is_sooner_over_udp());
        look_up().note_udp_from_afar(true, Some(false));
        assert!(look_up().is_sooner_over_udp());
        shift(&look_up(), -seconds(DAY));
        assert!(!look_up().is_sooner_over_udp());
        look_up().note_udp_from_afar(true, None);
        look_up().note_udp_from_afar(false, None);
        assert!(!look_up().is_sooner_over_udp());
        assert!(look_up().place.unwrap().read().is_none());
    }

    #[test]
    fn a_server_was_just_used_for_a_fifth_of_a_second() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = || Memory::for_test(cache.path(), "box");
        // Nothing is remembered of this one.
        look_up().note_use();
        assert!(!look_up().was_just_used());
        look_up().note_udp_from_afar(true, None);
        // A busy machine can pause in between.
        assert!((0..50).any(|_| {
            look_up().note_use();
            look_up().was_just_used()
        }));
        std::thread::sleep(Duration::from_millis(210));
        assert!(!look_up().was_just_used() && look_up().is_sooner_over_udp());
        // Something else there is neither waited for nor followed.
        let path = look_up().place.unwrap().path();
        std::fs::remove_file(&path).unwrap();
        let other = cache.path().join("other");
        std::fs::write(&other, "").unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        let before = other.metadata().unwrap().modified().unwrap();
        look_up().note_use();
        assert_eq!(other.metadata().unwrap().modified().unwrap(), before);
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
        assert_eq!(Directory::for_test(cache.path()).files().unwrap().len(), 1);
        // Nothing can be remembered without a place for it.
        assert!(!UdpMemory::default().note_slower());
    }

    #[test]
    fn a_speed_is_remembered_for_each_way_and_for_an_hour() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = |way| Memory::for_test(cache.path(), "box").going(way);
        let (to, from) = (|| look_up(Way::ToServer), || look_up(Way::FromServer));
        let speed = |megabytes: f64, guess| Speed {
            rate: megabytes * 1e6,
            proven: megabytes * if guess { 4e5 } else { 1e6 },
            round_trip: Duration::from_millis(100),
            smooth: guess,
        };
        assert_eq!(to().speed(), None);
        to().note_speed(speed(80.0, false));
        assert_eq!(to().speed(), Some(speed(80.0, false)));
        assert_eq!(from().speed(), None);
        from().note_speed(speed(9.0, true));
        assert_eq!(from().speed(), Some(speed(9.0, true)));
        // A copy with too little to send to find out does not count against it.
        to().note_speed(speed(20.0, true));
        assert_eq!(to().speed(), Some(speed(80.0, false)));
        // Nor does it confirm that. So another one finds out again after an hour.
        shift(&to().memory, -seconds(HOUR / 2));
        to().note_speed(speed(20.0, true));
        assert_eq!(to().speed(), Some(speed(80.0, false)));
        shift(&to().memory, -seconds(HOUR / 2));
        assert_eq!(to().speed(), None);
        to().note_speed(speed(20.0, true));
        assert_eq!(to().speed(), Some(speed(20.0, true)));
        // Another copy finds it slower.
        to().note_speed(speed(70.0, false));
        to().note_speed(speed(30.0, false));
        assert_eq!(to().speed(), Some(speed(30.0, false)));
        // One that finds nothing new does not write.
        let file = to().memory.place.unwrap().path();
        let written = || std::fs::metadata(&file).unwrap().ino();
        let before = written();
        to().note_speed(speed(29.0, false));
        assert_eq!(written(), before);
        // About as fast, but no guess any more, or again.
        let guess = Speed {
            proven: 25e6,
            ..speed(30.0, false)
        };
        let to_guess = || shift(&to().memory, -2 * seconds(HOUR));
        to_guess();
        to().note_speed(guess);
        assert_eq!(to().speed(), Some(guess));
        to().note_speed(speed(28.0, false));
        assert_eq!(to().speed(), Some(speed(28.0, false)));
        // As fast, but on another path.
        let elsewhere = Speed {
            round_trip: Duration::from_millis(30),
            ..speed(30.0, false)
        };
        to().note_speed(elsewhere);
        assert_eq!(to().speed(), Some(elsewhere));
        assert_eq!(UdpMemory::default().speed(), None);
    }

    #[test]
    fn the_way_that_data_took_is_remembered_for_a_day_without_its_address() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = |of: &str| Memory::for_test(cache.path(), of).going(Way::ToServer);
        let addresses = ["10.0.0.7:47600", "[2001:db8::7]:47600"].map(|it| it.parse().unwrap());
        let route = Route {
            address: addresses[1],
            round_trip: Duration::from_millis(80),
            segment: 1452,
            guarded: true,
        };
        assert_eq!(look_up("box").route(&addresses), None);
        look_up("box").note_route(&route, true);
        assert_eq!(look_up("box").route(&addresses), Some((route, true)));
        // The port may be another one each time, but the address has to be there.
        let address: SocketAddr = "[2001:db8::7]:47605".parse().unwrap();
        let moved = Route { address, ..route };
        assert_eq!(look_up("box").route(&[address]), Some((moved, true)));
        assert_eq!(look_up("box").route(&addresses[..1]), None);
        assert_eq!(look_up("other").route(&addresses), None);
        // The files do not even tell that two servers have an address in common.
        look_up("other").note_route(&route, false);
        let known = |of| {
            let text = std::fs::read_to_string(look_up(of).memory.place.unwrap().path()).unwrap();
            assert!(!text.contains("2001:db8"), "{text}");
            serde_json::from_str::<Facts>(&text)
                .unwrap()
                .udp_route
                .unwrap()
        };
        assert_ne!(known("box").address, known("other").address);

        // Data that goes the other way takes it as well.
        let down = Memory::for_test(cache.path(), "box").going(Way::FromServer);
        assert!(down.route(&addresses).is_some());
        let pass = |time| shift(&look_up("box").memory, -seconds(time));
        pass(DAY - HOUR);
        assert!(look_up("box").route(&addresses).is_some());
        look_up("box").note_route(&route, true);
        pass(DAY - HOUR);
        assert!(look_up("box").route(&addresses).is_some());
        pass(2 * HOUR);
        assert_eq!(look_up("box").route(&addresses), None);

        // What a copy on this way finds out counts, but not for longer.
        look_up("box").note_route(&route, true);
        pass(DAY - HOUR);
        let smaller = Route {
            segment: 1232,
            guarded: false,
            ..route
        };
        look_up("box").correct_route(&smaller);
        assert_eq!(look_up("box").route(&addresses), Some((smaller, true)));
        pass(2 * HOUR);
        assert_eq!(look_up("box").route(&addresses), None);

        // No such datagrams are ever tried. Somebody has changed the file.
        look_up("box").note_route(
            &Route {
                segment: 37,
                ..route
            },
            true,
        );
        assert_eq!(look_up("box").route(&addresses), None);

        look_up("box").note_route(&route, true);
        look_up("box").correct_route(&Route {
            address: addresses[0],
            ..smaller
        });
        assert_eq!(look_up("box").route(&addresses), Some((route, true)));
        look_up("box").forget_route();
        assert_eq!(look_up("box").route(&addresses), None);
    }

    #[test]
    fn a_server_is_told_from_others_and_from_another_network() {
        let of = |port, ports, addresses: &[&str], client: &str| {
            let client = Some(client.parse().unwrap());
            let addresses = addresses.iter().copied();
            let memory = Memory::of_server("box", port, ports, addresses, client);
            memory.place.map(|place| place.name)
        };
        if !is_on() {
            // Whoever runs this has turned it off.
            return;
        }
        let (ports, addresses) = ((47_600, 47_699), ["10.0.0.7", "2001:db8::7"]);
        let known = of(None, ports, &addresses, "198.51.100.4");
        assert!(known.is_some());
        let reversed = ["2001:db8::7", "10.0.0.7"];
        assert_eq!(of(None, ports, &reversed, "198.51.100.4"), known);
        assert_eq!(of(None, ports, &addresses, "::ffff:198.51.100.4"), known);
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
        let place = look_up().place.unwrap().path();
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
        std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert!(!look_up().is_port_blocked());
    }

    #[test]
    fn the_oldest_files_make_room() {
        let cache = crate::test_support::tempdir().unwrap();
        let directory = Directory::for_test(cache.path());
        drop(directory.open(true).unwrap());
        let old = |n: usize| directory.path.join(format!("{PREFIX}{n:032x}"));
        let write = |file: PathBuf, seconds: u64| {
            std::fs::write(&file, b"{}").unwrap();
            let changed = SystemTime::now() - Duration::from_secs(seconds);
            let file = File::options().write(true).open(&file).unwrap();
            file.set_modified(changed).unwrap();
        };
        (0..MOST_FILES).for_each(|n| write(old(n), 10_000 - n as u64));
        // These are not ours, however old.
        let theirs = ["theirs", "0123456789abcdef0123456789abcdef"];
        let theirs = theirs.map(|name| directory.path.join(name));
        theirs.iter().for_each(|it| write(it.clone(), 100_000));
        Memory::for_test(cache.path(), "box").port_answered();
        let left = directory.files().unwrap().len();
        assert_eq!(left, MOST_FILES + 1 - MOST_FILES / 10);
        assert!(Memory::for_test(cache.path(), "box").may_port_answer());
        assert!(!old(MOST_FILES / 10 - 1).exists() && old(MOST_FILES / 10).exists());
        assert!(theirs.iter().all(|it| it.exists()));
    }

    #[test]
    fn a_place_that_is_not_ours_stays_as_it_is() {
        let temporary = crate::test_support::tempdir().unwrap();
        let path = |name: &str| temporary.path().join(name);
        let mode = |name: &str| path(name).metadata().unwrap().permissions().mode() & 0o777;
        let set_mode = |name: &str, mode| {
            std::fs::set_permissions(path(name), std::fs::Permissions::from_mode(mode)).unwrap()
        };
        // One that the user has chosen, among other things.
        std::fs::create_dir(path("project")).unwrap();
        set_mode("project", 0o755);
        let chosen = |name: &str| Directory {
            path: path(name),
            in_cache: false,
        };
        let look_up = |name: &str| Memory::look_up(Some(chosen(name)), "box");
        look_up("project/some.memory").port_did_not_answer();
        assert!(look_up("project/some.memory").is_port_blocked());
        assert_eq!(
            (mode("project"), mode("project/some.memory")),
            (0o755, 0o700)
        );
        // Only what we made goes.
        let unfinished = path("project/some.memory/.syq-tmp-1f-2e");
        std::fs::write(&unfinished, b"{}").unwrap();
        for name in ["notes", "0123456789abcdef0123456789abcdef", ".tmpAb12xy"] {
            std::fs::write(path("project/some.memory").join(name), b"kept").unwrap();
        }
        std::fs::create_dir(path("project/some.memory/photos")).unwrap();
        chosen("project/some.memory").clear().unwrap();
        assert!(!look_up("project/some.memory").is_port_blocked() && !unfinished.exists());
        let left = std::fs::read_dir(path("project/some.memory")).unwrap();
        assert_eq!(left.count(), 4);
        // Nothing is written to a directory of somebody else's, or through a link.
        std::fs::create_dir(path("project/their.memory")).unwrap();
        set_mode("project/their.memory", 0o755);
        symlink(path("project/some.memory"), path("project/link.memory")).unwrap();
        std::fs::write(path("project/file.memory"), b"kept").unwrap();
        for name in ["their", "link", "file"] {
            let name = format!("project/{name}.memory");
            look_up(&name).port_did_not_answer();
            assert!(!look_up(&name).is_port_blocked(), "{name}");
            assert!(chosen(&name).clear().is_err(), "{name}");
        }
        assert_eq!(mode("project/their.memory"), 0o755);
        assert_eq!(
            std::fs::read_dir(path("project/their.memory"))
                .unwrap()
                .count(),
            0
        );
        chosen("project/missing.memory").clear().unwrap();
        // The directory goes if nothing is left in it.
        look_up("project/other.memory").port_did_not_answer();
        chosen("project/other.memory").clear().unwrap();
        assert!(!path("project/other.memory").exists());
    }

    #[test]
    fn a_copy_works_without_a_cache_of_its_own() {
        let temporary = crate::test_support::tempdir().unwrap();
        let path = |name: &str| temporary.path().join(name);
        std::fs::write(path("file"), "").unwrap();
        let of = Memory::for_test(&path("file"), "box");
        of.port_did_not_answer();
        assert!(!Memory::for_test(&path("file"), "box").is_port_blocked());
        // A directory that others can write to is not believed, until it is ours again.
        let look_up = || Memory::for_test(&path("own"), "box");
        look_up().port_did_not_answer();
        let ours = Directory::for_test(&path("own")).path;
        std::fs::set_permissions(&ours, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!look_up().is_port_blocked());
        look_up().port_did_not_answer();
        assert!(look_up().is_port_blocked());
        // Nor does that keep it from being cleared.
        std::fs::set_permissions(&ours, std::fs::Permissions::from_mode(0o777)).unwrap();
        Directory::for_test(&path("own")).clear().unwrap();
        assert!(!ours.exists());
    }

    #[test]
    fn udp_is_not_left_out_in_a_network_that_nobody_knows() {
        let cache = crate::test_support::tempdir().unwrap();
        let known = Memory::for_test(cache.path(), "box");
        let unknown = Memory {
            tells_networks: false,
            ..known.clone()
        };
        assert!(!unknown.going(Way::ToServer).note_slower());
        assert!(known.going(Way::ToServer).note_slower());
        let known = Memory::for_test(cache.path(), "box");
        let unknown = Memory {
            tells_networks: false,
            ..known.clone()
        };
        assert!(known.going(Way::ToServer).was_slower());
        assert!(!unknown.going(Way::ToServer).was_slower());
        unknown.port_did_not_answer();
        assert!(Memory::for_test(cache.path(), "box").is_port_blocked());
    }
}
