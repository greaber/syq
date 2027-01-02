//! New files that a distant service holds up.
//!
//! AWS takes 57 kB at a time over a new connection, and mostly stops that after 3 to 9 round trips,
//! but sometimes only after 18. Over an ocean, a few files of a megabyte are then under way for a
//! second longer than all others, while hundreds of connections are idle that take a megabyte in
//! one or two round trips. So once no other files are left, such a file gets another attempt over
//! one of these, under the same conditions as one that gets no answer.
//!
//! The first attempt goes on, and the one that is answered first counts. The other one is reset.
//! Otherwise, the system would still send what it has, and the service could store the file again
//! after somebody has removed it.
use super::{Second, State, SMALL};
use crate::s3::{
    stall::Tries,
    tuning::{Budget, HIGH_LATENCY},
};
use std::{
    sync::{atomic::Ordering::Relaxed, Arc},
    time::Duration,
};
use tokio::time::Instant;

/// So many at a time, and how often to look for them.
const MOST: usize = 16;
pub(super) const LOOKS: Duration = Duration::from_millis(50);
/// Another attempt has to save at least this, if it takes so many round trips to send a file and
/// get its answer over a connection that is up to speed.
const SAVES: Duration = Duration::from_millis(100);
const FAST: u32 = 3;
/// A connection is up to speed once it has carried a file of this size.
const CARRIES: u64 = 256 << 10;

#[derive(Default)]
pub(in crate::s3::tuning) struct HeldUp {
    /// The whole files under way, and those that are stored but not settled yet.
    under_way: usize,
    stored: usize,
    /// Whether any connection is up to speed, and how many of these are idle once no other files
    /// are left. Until then, those may need them.
    any: bool,
    idle: Option<usize>,
    /// How many of the other attempts were answered first, and how many were not.
    won: usize,
    lost: usize,
}
impl HeldUp {
    #[cfg(test)]
    pub fn idle(&self) -> Option<usize> {
        self.idle
    }
    /// Forget the last batch, except for what is under way.
    pub fn restart(&mut self) {
        *self = Self {
            under_way: self.under_way,
            stored: self.stored,
            ..Self::default()
        };
    }
}

/// A whole file that is under way.
pub(super) struct UnderWay<'a>(&'a Budget);
impl Drop for UnderWay<'_> {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().held_up.under_way -= 1;
    }
}

impl Budget {
    /// So many files are to be uploaded, those that turn out to need nothing included.
    pub fn expect_files(&self, files: usize) {
        self.unfinished.store(files as u64, Relaxed);
    }
    /// One of them is done, or has failed for good.
    pub fn file_settled(&self) {
        let mut state = self.state.lock().unwrap();
        self.unfinished.fetch_sub(1, Relaxed);
        state.held_up.stored = state.held_up.stored.saturating_sub(1);
        let held_up = &state.held_up;
        // Nothing was sent for some, and others went in parts.
        if held_up.any && held_up.idle.is_none() && self.only_these_are_left(&state) {
            state.held_up.idle = Some(1);
            self.only_these.notify_waiters();
        }
    }
    pub(super) fn file_under_way(&self) -> UnderWay<'_> {
        self.state.lock().unwrap().held_up.under_way += 1;
        UnderWay(self)
    }
    fn only_these_are_left(&self, state: &State) -> bool {
        let under_way = state.held_up.under_way + state.held_up.stored;
        self.unfinished.load(Relaxed) <= under_way as u64
    }
    /// A connection has carried a file of `length` bytes, which is still under way for now.
    pub(super) fn carried(&self, length: u64) {
        let (mut state, carries) = (self.state.lock().unwrap(), length >= CARRIES);
        state.held_up.any |= carries;
        let only_these = self.only_these_are_left(&state);
        state.held_up.stored += 1;
        if !only_these {
            return;
        }
        let before = state.held_up.idle;
        state.held_up.idle = Some(before.unwrap_or(0) + usize::from(carries));
        if before.is_none() {
            self.only_these.notify_waiters();
        }
    }
    /// Whether to look for files that are held up.
    pub(super) fn may_help(&self) -> bool {
        self.state.lock().unwrap().held_up.idle.is_some()
    }
    /// Whether the service is so far away that a few more round trips take long.
    pub(super) fn is_far(&self) -> bool {
        let job = self.job.get();
        job.is_some_and(|job| job.exact_round() >= HIGH_LATENCY)
    }
    /// A file of `length` bytes gets another attempt beside the one among `tries` now, if the
    /// service holds that one up.
    pub(super) fn begins_beside(self: &Arc<Self>, length: u64, tries: &Tries) -> Option<Second> {
        let (job, now) = (self.job.get()?, Instant::now());
        let mut state = self.state.lock().unwrap();
        let left = self.only_these_are_left(&state);
        let idle = state.held_up.idle.filter(|idle| left && *idle > 0)?;
        // They may be no faster with this service, or it may refuse them.
        let pays = state.held_up.lost <= state.held_up.won + 1;
        let room = state.pressure.is_none() && state.has_room_beside(MOST, now);
        let affords =
            state.overdue.affords(length) || state.overdue.none_in_vain() && length <= SMALL;
        if !(pays && room && affords) {
            return None;
        }
        let round = job.exact_round();
        let left = round.saturating_mul(tries.held_up()?);
        if left < FAST * round + SAVES {
            return None;
        }
        // One of both will be.
        state.overdue.sends_again(length);
        state.held_up.idle = Some(idle - 1);
        tries.goes_beside();
        crate::s3::diagnostics::record(serde_json::json!({
            "phase": "file_held_up",
            "bytes": length,
            "left_s": left.as_secs_f64(),
        }));
        Some(self.second(&mut state, None, true))
    }
    /// A file that had another attempt beside the first is stored. That one `won`, or the first
    /// one did.
    pub(super) fn stored_beside(&self, won: bool, tries: &Tries) {
        tries.end_rest();
        let held_up = &mut self.state.lock().unwrap().held_up;
        match won {
            true => held_up.won += 1,
            false => held_up.lost += 1,
        }
    }
    /// Such another attempt failed. The first one goes on by itself, and may be overdue later.
    pub(super) fn failed_beside(&self, tries: &Tries) {
        tries.goes_alone();
        self.state.lock().unwrap().held_up.lost += 1;
    }
}
