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
    /// The whole files under way, and the most there have been. Each has a connection, and those
    /// that are not needed any more are idle.
    under_way: usize,
    most: usize,
    /// Those that are stored, but not settled yet.
    stored: usize,
    /// Whether any connection is up to speed.
    any: bool,
    /// Whether the files under way know that no others are left.
    told: bool,
    /// How many of the other attempts were answered first, and how many were not.
    won: usize,
    lost: usize,
}
impl HeldUp {
    /// Forget the last batch, except for what is under way.
    pub fn restart(&mut self) {
        *self = Self {
            under_way: self.under_way,
            most: self.under_way,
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

/// Once nobody waits for the attempts at a file any more, those that are still in flight end.
pub(super) struct EndsRest<'a>(pub &'a Tries);
impl Drop for EndsRest<'_> {
    fn drop(&mut self) {
        self.0.end_rest();
    }
}

impl Budget {
    /// So many files are to be uploaded, those that turn out to need nothing included, and those
    /// that were uploaded before not.
    pub fn expect_files(&self, files: usize) {
        let mut state = self.state.lock().unwrap();
        state.held_up.stored = 0;
        self.unfinished.store(files as u64, Relaxed);
    }
    /// One of them is done, or has failed for good.
    pub fn file_settled(&self) {
        let mut state = self.state.lock().unwrap();
        self.unfinished.fetch_sub(1, Relaxed);
        state.held_up.stored = state.held_up.stored.saturating_sub(1);
        self.tell(&mut state);
    }
    pub(super) fn file_under_way(&self) -> UnderWay<'_> {
        let mut state = self.state.lock().unwrap();
        let held_up = &mut state.held_up;
        held_up.under_way += 1;
        held_up.most = held_up.most.max(held_up.under_way);
        self.tell(&mut state);
        UnderWay(self)
    }
    /// A file of `length` bytes is stored, and still under way for now.
    pub(super) fn carried(&self, length: u64) {
        let mut state = self.state.lock().unwrap();
        state.held_up.any |= length >= CARRIES;
        self.tell(&mut state);
        state.held_up.stored += 1;
    }
    /// Have the files under way look whether they are held up, if no others are left, and another
    /// attempt could be faster.
    fn tell(&self, state: &mut State) {
        let before = state.held_up.told;
        state.held_up.told = self.may_help_in(state);
        if state.held_up.told && !before {
            self.only_these.notify_waiters();
        }
    }
    fn may_help_in(&self, state: &State) -> bool {
        let under_way = state.held_up.under_way + state.held_up.stored;
        state.held_up.any && self.unfinished.load(Relaxed) <= under_way as u64
    }
    pub(super) fn may_help(&self) -> bool {
        self.may_help_in(&self.state.lock().unwrap())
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
        let held_up = &state.held_up;
        let idle = held_up.most > held_up.under_way + state.silent.seconds;
        // They may be no faster with this service, or it may refuse them.
        let pays = held_up.lost <= held_up.won + 1;
        if !(self.may_help_in(&state) && idle && pays) {
            return None;
        }
        let room = state.pressure.is_none() && state.has_room_beside(MOST, now);
        let affords =
            state.overdue.affords(length) || state.overdue.none_in_vain() && length <= SMALL;
        // Before, nobody may have known how far away the service is.
        let round = Some(job.exact_round()).filter(|round| *round >= HIGH_LATENCY)?;
        if !(room && affords) {
            return None;
        }
        let left = round.saturating_mul(tries.held_up()?);
        if left < FAST * round + SAVES {
            return None;
        }
        // One of both will be.
        state.overdue.sends_again(length);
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
    pub(super) fn stored_beside(&self, won: bool) {
        let held_up = &mut self.state.lock().unwrap().held_up;
        // The connection of the other one is gone.
        held_up.most -= 1;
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
