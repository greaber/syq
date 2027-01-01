//! The first lookups of an upload, sent along with preparing its destination.
//!
//! The planner looks a scanned batch up at the destination
//! (`Request::PlanBatch`), and can do so for the first one only once the
//! destination is prepared: a round trip each. So the scan of the source
//! starts before that. If it is done at once, as that of a small source is,
//! the request to prepare the destination names what it found, and the
//! receiver looks that up if there is something at the destination. It also
//! hashes small files that differ in size or time from their source, which a
//! worker would ask for next (`HashedAhead`).
//!
//! The planner takes the answers instead of its first lookup, which is about all
//! of these paths (`Known`): what one small source holds is one batch, and those
//! of several sources are looked up together. If the paths turn out to be others,
//! or if something was sent to the destination meanwhile that may have changed
//! what is there, it asks in its turn, as it would have without this.
//! Hashes count as long as the file they are of has not changed, which the
//! receiver checks as it patches it.

use super::*;
use crate::scan::Peeked;

/// The most entries, which are one batch of the scan, and bytes of destination
/// paths that are looked up together.
pub(super) const ENTRIES: usize = 2048;
const PATH_BYTES: usize = 64 << 10;
/// The same if the files can leave together with them. Most of each path is as in the one
/// before, and takes little on the way.
const PATH_BYTES_TO_SEND: usize = 512 << 10;

/// The most that these paths take on the way. Together with the requests
/// before them, that fits in the ten packets that TCP sends before it waits
/// for a first reply. So the reply of a destination that has no use for them,
/// as it is new, takes no more round trips.
pub(super) const SENT_BYTES: usize = 12_800;

/// The same if the copy was made before, and the destination does not have to answer
/// with the hashes of so many files. Then it probably has a use for them, and one or
/// two round trips more save others.
const SENT_BYTES_AGAIN: usize = 64 << 10;

/// About what the size and time of a file take on the way. The times of files
/// that were not made together do not compress.
const STAMP_BYTES: usize = 12;

/// How long the request that prepares the destination waits for the scan of
/// the source, which goes on meanwhile and afterwards. No longer than a round
/// trip takes, once the reply to an earlier request has shown that: there is
/// no more to save.
const WAIT: std::time::Duration = std::time::Duration::from_millis(4);
/// If the files can leave together with that request, this saves three round trips, and is
/// worth this part of one more.
const WAIT_TO_SEND: u32 = 4;
const LOOK_EVERY: std::time::Duration = std::time::Duration::from_micros(250);

/// The most time that the receiver spends on hashing, apart from finishing a
/// file. It is no more than half of the round trip that this saves. That is
/// often not known yet, and may then be short as well as long.
const HASHING: std::time::Duration = std::time::Duration::from_millis(25);
const HASHING_AT_FIRST: std::time::Duration = std::time::Duration::from_millis(10);

/// A source, and where it goes itself.
pub(super) struct Source {
    pub root: ScanRoot,
    pub target: PathBytes,
}

/// What a copy takes of its sources, and how it tells the receiver.
pub(super) struct Telling<'a> {
    /// As in `PlannedNames`.
    pub or_root: bool,
    pub links: bool,
    pub specials: bool,
    pub compress: bool,
    pub rule: ReplaceRule,
    /// The receiver is to hash files that the copy may replace, in blocks of this
    /// size. For that it is told what each source is like, if there is room.
    pub hash_block: Option<u64>,
    /// Whether `--where` selects this entry of the source at this place, which is no
    /// directory. None if that fails, which stops the copy.
    pub selects: &'a dyn Fn(usize, &Entry) -> Option<bool>,
    /// Whether the copy takes files of this size.
    pub takes_size: &'a dyn Fn(u64) -> bool,
    /// The copy links files that are linked in the source.
    pub hardlinks: bool,
    /// What may go along with the names.
    pub ahead: Option<ahead::Offer<'a>>,
    /// Told that the scan takes long, so that the copy is not small.
    pub takes_long: &'a dyn Fn(&mut dyn Conn) -> Result<()>,
}

pub(super) struct Foreseen {
    pub names: PlannedNames,
    pub chosen: Option<ahead::Chosen>,
    pub sizes: Sizes,
}

/// How many files, and how much is in them.
#[derive(Clone, Copy)]
pub(super) struct Sizes {
    /// What the copy probably sends: what has changed since it was made before, if it was.
    pub to_send: (usize, u64),
    pub in_all: (usize, u64),
}

/// Start the scans of `sources` for the planner to take later. If all that they
/// hold is known soon, say where the copy puts it. None if there is too much, if
/// one could find there what another one has put there, or if there are special
/// files or links of files and the copy takes those: only the planner knows which
/// of them the receiver can create, and creates links once the files are there.
pub(super) fn scan_ahead(
    src: &mut dyn Conn,
    dst: &mut dyn Conn,
    sources: Vec<Source>,
    ignore: &[String],
    telling: &Telling<'_>,
) -> Option<Foreseen> {
    let (roots, targets): (Vec<_>, Vec<_>) =
        sources.into_iter().map(|it| (it.root, it.target)).unzip();
    let most = ENTRIES.min(crate::scan::batch_entries());
    if targets.len() > most || !are_apart(&targets) {
        return None;
    }
    // Should this fail, the scan that is not started here reports it.
    src.scan_in_advance(roots, ignore).ok()?;
    let began = std::time::Instant::now();
    loop {
        match src.peek_scans(most, std::time::Instant::now() + LOOK_EVERY) {
            Peeked::All(_) => break,
            Peeked::NotYet => {
                (telling.takes_long)(dst).ok()?;
                dst.release_requests().ok()?;
                let to_send = telling.ahead.as_ref().and_then(|offer| offer.over_udp);
                if !is_worth_waiting(began.elapsed(), dst.timed_round_trip(), to_send) {
                    return None;
                }
            }
            Peeked::No => return None,
        }
    }
    let Peeked::All(found) = src.peek_scans(most, began) else {
        return None;
    };
    let mut names = PlannedNames {
        or_root: telling.or_root,
        rule: telling.rule,
        ..Default::default()
    };
    let (mut directories, mut others) = (Vec::new(), Vec::new());
    let to_send = telling.ahead.as_ref().and_then(|offer| offer.over_udp);
    let mut room = match to_send {
        Some(_) => PATH_BYTES_TO_SEND,
        None => PATH_BYTES,
    };
    let found = found.into_iter().zip(&targets).enumerate();
    let entries = found.flat_map(|(source, (entries, target))| {
        let entries = entries.into_iter();
        entries.map(move |entry| (source, target, entry))
    });
    for (source, target, entry) in entries {
        if telling.hardlinks && entry.nlink > 1 && entry.kind != Kind::Dir {
            return None;
        }
        // Even those that the copy never takes can stop it.
        if entry.kind != Kind::Dir && !(telling.selects)(source, entry)? {
            continue;
        }
        // Nothing is said about what the copy never takes.
        let list = match entry.kind {
            Kind::Dir => &mut names.directories,
            Kind::File => &mut names.others,
            Kind::Symlink if telling.links => &mut names.others,
            Kind::Symlink => continue,
            _ if telling.specials => return None,
            _ => continue,
        };
        let target = join(target, &entry.path);
        room = room.checked_sub(target.len())?;
        list.push(target);
        if entry.kind == Kind::Dir {
            directories.push(entry);
        } else {
            names.sources.push(match entry.kind {
                Kind::File if !(telling.takes_size)(entry.size) => LeafSource::Nothing,
                Kind::File => LeafSource::File {
                    size: entry.size,
                    mtime: entry.mtime,
                    nsec: entry.mtime_nsec,
                },
                _ => LeafSource::Symlink,
            });
            others.push((source, entry));
        }
    }
    let mut stamps = if telling.hash_block.is_some() || telling.ahead.is_some() {
        names.sources.len() * STAMP_BYTES
    } else {
        0
    };
    let sent = sent_bytes(&names, telling.compress, stamps);
    let since = telling.ahead.as_ref().and_then(|offer| offer.since);
    let again = since.is_some() && telling.rule.trusts_time;
    let is_new = |entry: &Entry| !again || since < Some((entry.ctime, entry.ctime_nsec));
    let mut sizes = Sizes {
        to_send: (0, 0),
        in_all: (0, 0),
    };
    for (source, (_, entry)) in names.sources.iter().zip(&others) {
        if let LeafSource::File { size, .. } = source {
            let add = |sum: &mut (usize, u64)| *sum = (sum.0 + 1, sum.1 + size);
            add(&mut sizes.in_all);
            if is_new(entry) {
                add(&mut sizes.to_send);
            }
        }
    }
    if let (Some(since), true) = (
        since,
        telling.rule.trusts_time && sent + stamps > SENT_BYTES,
    ) {
        // One digest tells whether the destination has all that has not changed since.
        let mut unchanged = Vec::new();
        for (source, (_, entry)) in names.sources.iter_mut().zip(&others) {
            let is_file = matches!(source, LeafSource::File { .. });
            if is_file && (entry.ctime, entry.ctime_nsec) <= since {
                *source = LeafSource::Unchanged;
                unchanged.push((entry.size, entry.mtime));
            }
        }
        stamps -= unchanged.len() * STAMP_BYTES;
        names.unchanged = Some(crate::proto::stamps(unchanged.into_iter()));
    }
    let most = if again { SENT_BYTES_AGAIN } else { SENT_BYTES };
    // If the files leave together with these names, it does not matter that there are more.
    let goes_over_udp = |offer: &&ahead::Offer| offer.over_udp.is_some() && !again;
    let over_udp = telling.ahead.as_ref().filter(goes_over_udp);
    if sent > most && (over_udp.is_none() || sent > SENT_BYTES_AGAIN) {
        return None;
    }
    // Only the names would be sent later in any case.
    let few = sent + stamps <= SENT_BYTES || again && stamps <= SENT_BYTES / 4;
    let room = most.checked_sub(sent + stamps).filter(|_| few);
    names.hashing = telling
        .hash_block
        .filter(|_| room.is_some())
        .map(|block| HashingAhead {
            block,
            most: time_for_hashing(dst.timed_round_trip()),
        });
    let choose = |offer: &ahead::Offer, taken, room| {
        offer.choose(&directories, &others, &names, (taken, room))
    };
    let with_names = telling.ahead.as_ref().zip(room);
    let mut chosen = with_names.and_then(|(offer, room)| choose(offer, sent + stamps, room));
    if let Some(offer) = over_udp.filter(|_| !chosen.as_ref().is_some_and(|it| it.sends())) {
        // The names take the same way as the files then. So the request is as short as without
        // them if that leads nowhere.
        let apart = choose(offer, 0, SENT_BYTES_AGAIN);
        let fit = room.is_some();
        chosen = apart.and_then(|it| it.and_names(fit)).or(chosen);
    }
    let is_apart = chosen.as_ref().is_some_and(|it| it.takes_names());
    if sent > most && !is_apart {
        return None;
    }
    if names.hashing.is_none() && chosen.is_none() {
        names.sources = Vec::new();
        names.unchanged = None;
    }
    Some(Foreseen {
        names,
        chosen,
        sizes,
    })
}

/// Whether several sources that go to these `targets` in one directory have names
/// that no file system takes for the same (`planner::independent`).
fn are_apart(targets: &[PathBytes]) -> bool {
    let mut names = std::collections::HashSet::new();
    let mut is_another = |target: &PathBytes| {
        let name = spelling::spelling(split_name(target).1);
        name.is_some_and(|name| names.insert(name))
    };
    targets.len() == 1 || targets.iter().all(&mut is_another)
}

fn time_for_hashing(round_trip: Option<std::time::Duration>) -> std::time::Duration {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_SCAN_AHEAD_WAIT").is_some() {
        return std::time::Duration::from_secs(60);
    }
    round_trip.map_or(HASHING_AT_FIRST, |time| HASHING.min(time / 2))
}

/// Whether the round trip that can be saved may still take longer than this has. One takes as
/// long as `to_send` if files can go along.
fn is_worth_waiting(
    waited: std::time::Duration,
    round_trip: Option<std::time::Duration>,
    to_send: Option<std::time::Duration>,
) -> bool {
    let wait = round_trip.map_or(WAIT, |time| time.min(WAIT));
    waited < to_send.map_or(wait, |time| wait.max(time / WAIT_TO_SEND))
}

/// About what the paths take on the way, or more than that if it is little with
/// this many `others`.
fn sent_bytes(names: &PlannedNames, compress: bool, others: usize) -> usize {
    let paths = || names.directories.iter().chain(&names.others);
    let bytes = paths().map(|path| path.len() + 1).sum();
    if !compress || bytes + others <= SENT_BYTES / 4 {
        return bytes;
    }
    let mut together = Vec::with_capacity(bytes);
    for path in paths() {
        together.push(path.len() as u8);
        together.extend_from_slice(path);
    }
    // As a connection does it that has sent little so far. One to a distant
    // server sends them in less.
    match crate::compression::Compressor::new().encode(&together) {
        Ok(Some((_, sent))) => sent,
        _ => bytes,
    }
}

/// The hashes that came with the answers, by path.
#[derive(Debug, Default)]
pub(super) struct HashedAhead(Mutex<std::collections::HashMap<PathBytes, ExistingHashes>>);

impl HashedAhead {
    pub(super) fn keep(&self, names: &PlannedNames, hashes: Vec<(u32, ExistingHashes)>) {
        let named = hashes.into_iter().filter_map(|(index, hashes)| {
            let path = names.others.get(index as usize)?;
            Some((path.clone(), hashes))
        });
        self.0.lock().unwrap().extend(named);
    }

    /// Take those of `files` among `jobs` out whose hashes are known, with
    /// what the receiver would reply if asked for these. They are given out
    /// once: a file that is compared again has changed.
    pub(super) fn take(
        &self,
        jobs: &[WorkerJob],
        files: &mut Vec<usize>,
    ) -> Option<(Vec<usize>, Response)> {
        let mut kept = self.0.lock().unwrap();
        if kept.is_empty() {
            return None;
        }
        let (mut known, mut replies) = (Vec::new(), Vec::new());
        files.retain(|&i| {
            let Some(hashes) = kept.remove(&jobs[i].dst()) else {
                return true;
            };
            // Of the file that the plan is about, which can be another one if
            // it was looked up again.
            let of = hashes.fingerprint.map(|file| (file.dev, file.ino));
            let expected = match jobs[i].target_condition {
                TargetCondition::Any => true,
                TargetCondition::Matches { dev, ino } => of == Some((dev, ino)),
                _ => false,
            };
            if expected {
                known.push(i);
                replies.push(Ok(hashes));
            }
            !expected
        });
        drop(kept);
        if known.is_empty() {
            return None;
        }
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_FORESEEN_LOOKUPS",
            format_args!("hashed {} of {}", known.len(), known.len() + files.len()),
        );
        #[cfg(debug_assertions)]
        let _ = crate::fsops::test_race_barrier(
            "SYQ_TEST_HASHED_AHEAD_READY_FILE",
            "SYQ_TEST_HASHED_AHEAD_CONTINUE_FILE",
            "comparison with hashes that came early",
        );
        Some((known, Response::ExistingHashes(replies)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn the_wait_for_a_scan_takes_no_longer_than_what_it_can_save() {
        let just_before = |time: Duration| time - Duration::from_nanos(1);
        for (round_trip, most) in [
            // Not known yet, or long: that it is known already says nothing.
            (None, WAIT),
            (Some(Duration::from_millis(100)), WAIT),
            (Some(Duration::from_micros(300)), Duration::from_micros(300)),
        ] {
            let is_worth = |waited| is_worth_waiting(waited, round_trip, None);
            assert!(is_worth(Duration::ZERO));
            assert!(is_worth(just_before(most)));
            assert!(!is_worth(most), "{round_trip:?}");
        }
        // Files that go along save more.
        for (to_send, most) in [(8, WAIT), (100, Duration::from_millis(25))] {
            let to_send = Some(Duration::from_millis(to_send));
            assert!(is_worth_waiting(just_before(most), None, to_send));
            assert!(!is_worth_waiting(most, None, to_send));
        }
        for (round_trip, most) in [
            (None, HASHING_AT_FIRST),
            (Some(Duration::from_millis(100)), HASHING),
            (Some(Duration::from_millis(1)), Duration::from_micros(500)),
        ] {
            assert_eq!(time_for_hashing(round_trip), most, "{round_trip:?}");
        }
    }
}
