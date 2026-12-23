//! The first lookups of an upload, sent along with preparing its destination.
//!
//! The planner looks a scanned batch up at the destination
//! (`Request::PlanBatch`), and can do so for the first one only once the
//! destination is prepared: a round trip each. So the scan of the source
//! starts before that. If it is done at once, as that of a small source is,
//! the request to prepare the destination names what it found, and the
//! receiver looks that up if there is something at the destination.
//!
//! All that a small source holds is one batch, so the answers serve as an early
//! lookup of the planner's first one (`EarlyLookup::answered`). Where a source
//! goes is only a guess at that time. If the paths turn out to be others, or
//! if something was sent to the destination meanwhile that may have changed
//! what is there, the batch asks in its turn, as it would have without this.

use super::*;
use crate::scan::Peeked;

/// The most entries, which are one batch of the scan, and bytes of destination
/// paths that are looked up together.
const ENTRIES: usize = 2048;
const PATH_BYTES: usize = 64 << 10;

/// The most that these paths take on the way. Together with the requests
/// before them, that fits in the ten packets that TCP sends before it waits
/// for a first reply. So the reply of a destination that has no use for them,
/// as it is new, takes no more round trips.
const SENT_BYTES: usize = 12 << 10;

/// How long the request that prepares the destination waits for the scan of
/// the source, which goes on meanwhile and afterwards. No longer than a round
/// trip takes, once the reply to an earlier request has shown that: there is
/// no more to save.
const WAIT: std::time::Duration = std::time::Duration::from_millis(4);
const LOOK_EVERY: std::time::Duration = std::time::Duration::from_micros(250);

/// The part of a source that a copy takes, and how it tells the receiver.
pub(super) struct Telling<'a> {
    /// Where the source itself goes.
    pub base: &'a [u8],
    pub links: bool,
    pub specials: bool,
    pub compress: bool,
}

/// Start the scan of `source` for the planner to take later. If all that it
/// holds is known soon, say where the copy puts it. None if there is too much,
/// or if there are special files and the copy takes those: only the planner
/// knows which of them the receiver can create.
pub(super) fn scan_ahead(
    src: &mut dyn Conn,
    dst: &mut dyn Conn,
    source: ScanRoot,
    ignore: &[String],
    telling: &Telling<'_>,
) -> Option<PlannedNames> {
    // Should this fail, the scan that is not started here reports it.
    src.scan_in_advance(source, ignore).ok()?;
    let most = ENTRIES.min(crate::scan::batch_entries());
    let began = std::time::Instant::now();
    loop {
        match src.peek_scan(most, std::time::Instant::now() + LOOK_EVERY) {
            Peeked::All(_) => break,
            Peeked::NotYet if is_worth_waiting(began.elapsed(), dst.timed_round_trip()) => {}
            Peeked::NotYet | Peeked::No => return None,
        }
    }
    let Peeked::All(entries) = src.peek_scan(most, began) else {
        return None;
    };
    let mut names = PlannedNames::default();
    let mut room = PATH_BYTES;
    for entry in entries {
        // Nothing is said about what the copy leaves out.
        let list = match entry.kind {
            Kind::Dir => &mut names.directories,
            Kind::File => &mut names.others,
            Kind::Symlink if telling.links => &mut names.others,
            Kind::Symlink => continue,
            _ if telling.specials => return None,
            _ => continue,
        };
        let target = join(telling.base, &entry.path);
        room = room.checked_sub(target.len())?;
        list.push(target);
    }
    (sent_bytes(&names, telling.compress) <= SENT_BYTES).then_some(names)
}

/// Whether the round trip that can be saved may still take longer than this has.
fn is_worth_waiting(waited: std::time::Duration, round_trip: Option<std::time::Duration>) -> bool {
    waited < round_trip.map_or(WAIT, |time| time.min(WAIT))
}

/// About what the paths take on the way.
fn sent_bytes(names: &PlannedNames, compress: bool) -> usize {
    let paths = || names.directories.iter().chain(&names.others);
    let bytes = paths().map(|path| path.len() + 1).sum();
    if !compress || bytes <= SENT_BYTES {
        return bytes;
    }
    let mut together = Vec::with_capacity(bytes);
    for path in paths() {
        together.push(path.len() as u8);
        together.extend_from_slice(path);
    }
    // As a connection does it that has sent little so far.
    match crate::compression::Compressor::new().encode(&together) {
        Ok(Some((_, sent))) => sent,
        _ => bytes,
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
            assert!(is_worth_waiting(Duration::ZERO, round_trip));
            assert!(is_worth_waiting(just_before(most), round_trip));
            assert!(!is_worth_waiting(most, round_trip), "{round_trip:?}");
        }
    }
}
