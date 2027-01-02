//! Uploads that only wait for their answers make room for others.
//!
//! Some services take a tenth of a second and more to answer an upload once they have all
//! of it. If most of the requests in flight wait for that, the path is idle in part. A higher
//! limit does not help: all of them would send at the same time, and lose packets. So at least
//! [`SENDING`] uploads may send, which is enough for a fast path, however many others wait for
//! their answers, up to [`WAITING`] times as many as the limit.
//!
//! Another upload needs another connection then. That only pays if most uploads have to wait
//! for longer than one takes to come up to speed ([`OPENS`], [`LEAST`]). Where the service
//! answers most of them sooner, nothing changes. Nor does it for the rest of a batch once the
//! service has refused a request, as it may take no more at once.
use super::{Budget, Place, State, Turn, CURRENT};
use crate::s3::stall::UploadInFlight;
use std::{
    collections::VecDeque,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{task::AbortHandle, time::Instant};

/// The round trips until a new connection has come up to speed, and the least that a wait has to
/// take. Google and AWS answer most uploads of a megabyte within 50 ms, and were slower with
/// more of them. Cloudflare takes 170 ms.
const OPENS: u32 = 8;
const LEAST: Duration = Duration::from_millis(80);
/// So many uploads at the same time keep a path of 10 Gbit/s busy. With 64 or 128, copies took
/// as long. With 256, they took a third longer over a path that loses packets, and long ones
/// more than twice as long.
pub(super) const SENDING: usize = 96;
/// The same for files under a megabyte, which mostly wait for a connection of their own first. With
/// half as many, copies took up to a fifth longer.
pub(super) const SENDING_SMALL: usize = 192;
/// Small files take a tenth of the time to send that they wait for their answers. With as many as
/// the limit, copies took up to a tenth longer. That is all there can be until as many as the limit
/// have their answers, and once those take `SLOWER` times as long as these did: a service may store
/// only so much at a time, and others would just wait in line there.
const WAITING: usize = 3;
const SLOWER: u32 = 2;
/// So many have to have waited for that long before it says anything.
const ENOUGH: usize = 16;
/// After so many answers, earlier ones count for half.
const RECENT: usize = 512;
/// A file of a megabyte takes a few times as long to send over a fast path.
const LOOK: Duration = Duration::from_millis(3);

/// How far the upload of a request has got.
#[derive(Default)]
pub(super) enum Upload {
    /// It is none, or nobody wants to know.
    #[default]
    Unknown,
    Sending(UploadInFlight),
    /// The service has had all of it since then.
    There(Instant),
}

/// The uploads of a batch that are in flight.
pub(super) struct Waits {
    /// The generation of the limit that the batch began with.
    batch: u64,
    long: Duration,
    /// How many uploads may send at the same time, and how many others there can be.
    sends: usize,
    most: usize,
    /// Those that the service was not seen to have yet.
    sending: Vec<Sending>,
    /// Since when it has had each of the others, in order.
    there: VecDeque<Instant>,
    /// How many had their answers sooner than after a `long` wait, and how many did not.
    soon: usize,
    late: usize,
    /// How long the first of those that were late waited in all, how many of them there are, and how
    /// many it takes. The very first ones are the quickest, and tell little.
    first: (Duration, u32),
    wave: u32,
    /// How long others have waited since then.
    lately: Duration,
    /// They once took `SLOWER` times as long. With fewer they may get faster, and slower again with
    /// more, so that holds for the rest of the batch.
    slower: bool,
    /// Whether they make room.
    makes_room: bool,
    watch: AbortHandle,
}
struct Sending {
    turn: Weak<Turn>,
    upload: UploadInFlight,
}
impl Sending {
    fn is_at(&self, place: &Place) -> bool {
        matches!(&place.upload, Upload::Sending(upload) if upload.is(&self.upload))
    }
    fn goes_on(&self) -> bool {
        let turn = self.turn.upgrade().filter(|_| !self.upload.is_over());
        turn.is_some_and(|turn| self.is_at(&turn.place.lock().unwrap()))
    }
}
impl Drop for Waits {
    fn drop(&mut self) {
        self.watch.abort();
    }
}
impl Waits {
    /// How many others there can be under this `limit`.
    fn most_of(&self, limit: usize) -> usize {
        let more = self.first.1 == self.wave && !self.slower;
        self.most.min(if more { WAITING * limit } else { limit })
    }
    /// The service has all of these uploads by `now`.
    fn arrive(&mut self, uploads: &[Sending], now: Instant) {
        for one in uploads {
            if let Some(turn) = one.turn.upgrade() {
                let mut place = turn.place.lock().unwrap();
                if one.is_at(&place) {
                    place.upload = Upload::There(now);
                    self.there.push_back(now);
                }
            }
        }
    }
    fn judge(&mut self, now: Instant) {
        let waits = |since: &Instant| now - *since >= self.long;
        let late = self.late + self.there.partition_point(waits);
        self.makes_room = late >= ENOUGH && late > self.soon;
    }
    /// An upload has its answer after it has waited so long for that, or failed.
    fn answered(&mut self, waited: Duration) {
        let late = waited >= self.long;
        self.count(late);
        if late && self.first.1 < self.wave {
            self.first = (self.first.0 + waited, self.first.1 + 1);
            self.lately = self.first.0 / self.first.1;
        } else if late {
            self.lately = (self.lately * 15 + waited) / 16;
            self.slower |= self.lately * self.first.1 > SLOWER * self.first.0;
        }
    }
    fn count(&mut self, late: bool) {
        if self.soon + self.late >= RECENT {
            (self.soon, self.late) = (self.soon / 2, self.late / 2);
        }
        match late {
            true => self.late += 1,
            false => self.soon += 1,
        }
    }
}

/// The request that the current task makes sends this upload now.
pub(in crate::s3) fn sends_upload(upload: &UploadInFlight) {
    let _ = CURRENT.try_with(|turn| {
        let mut state = turn.budget.state.lock().unwrap();
        if state.waits.is_none() {
            return;
        }
        let mut place = turn.place.lock().unwrap();
        state.advance(Instant::now());
        state.forget_upload(&mut place);
        if let Some(waits) = &mut state.waits {
            place.upload = Upload::Sending(upload.clone());
            waits.sending.push(Sending {
                turn: Arc::downgrade(turn),
                upload: upload.clone(),
            });
        }
    });
}

/// An attempt at the request of `turn` failed. It is not in flight until it is sent again, and
/// has not waited for an answer.
pub(super) fn upload_failed(turn: &Turn) {
    let mut state = turn.budget.state.lock().unwrap();
    let mut place = turn.place.lock().unwrap();
    state.advance(Instant::now());
    state.forget_upload(&mut place);
}

impl State {
    fn waits_of(&mut self, batch: u64) -> Option<&mut Waits> {
        self.waits.as_mut().filter(|waits| waits.batch == batch)
    }
    /// How many requests in flight count towards the limit.
    pub(super) fn counted(&self) -> usize {
        self.active.saturating_sub(self.waiting())
    }
    /// How many do not.
    pub(super) fn waiting(&self) -> usize {
        match &self.waits {
            Some(waits) if waits.makes_room => {
                // The others within the limit may send as well.
                let others = self.limit.saturating_sub(waits.sends);
                let room = waits.there.len().saturating_sub(others);
                room.min(waits.most_of(self.limit))
            }
            _ => 0,
        }
    }
    /// Whether there are as many others as it takes for enough to send. With a higher limit,
    /// there would be fewer of them, and as many in all. So nothing would tell whether it pays.
    pub(super) fn enough_send(&self) -> bool {
        let room = self.waiting();
        let enough = |waits: &Waits| self.limit > waits.sends && room < waits.most_of(self.limit);
        room > 0 && self.waits.as_ref().is_some_and(enough)
    }
    /// The request at `place` is no longer in flight, and nor is its upload.
    pub(super) fn upload_leaves(&mut self, place: &mut Place, now: Instant) {
        let waits = self.waits.as_ref().map_or(0, |waits| waits.there.len());
        // Only some of those that wait make room. Each has its share in that.
        let share = self.waiting() as f64 / waits.max(1) as f64;
        let was = self.forget_upload(place);
        place.made_room = match was {
            Upload::There(since) => (now - since).mul_f64(share),
            _ => Duration::ZERO,
        };
        if let Some(waits) = &mut self.waits {
            match was {
                Upload::Unknown => {}
                Upload::Sending(_) => waits.count(false),
                Upload::There(since) => waits.answered(now - since),
            }
        }
    }
    /// It may be sent again.
    fn forget_upload(&mut self, place: &mut Place) -> Upload {
        let was = std::mem::take(&mut place.upload);
        if let (Some(waits), Upload::There(since)) = (&mut self.waits, &was) {
            // An earlier batch has its own.
            if let Ok(at) = waits.there.binary_search(since) {
                waits.there.remove(at);
            }
        }
        was
    }
}
impl Budget {
    /// Let the uploads of the batch that has just been configured make room for others while
    /// they wait, up to `most` of them, so that `sends` can send. The service is a `round` trip
    /// away, and `is_there` tells whether it has all of an upload.
    pub(super) fn leave_out(
        self: &Arc<Self>,
        round: Duration,
        (sends, most): (usize, usize),
        is_there: impl Fn(&UploadInFlight) -> bool + Send + 'static,
    ) {
        let mut state = self.state.lock().unwrap();
        let (batch, budget) = (state.generation, Arc::downgrade(self));
        let watch = tokio::spawn(async move {
            loop {
                tokio::time::sleep(LOOK).await;
                let budget = budget.upgrade();
                if !budget.is_some_and(|budget| budget.see_waiting(batch, &is_there)) {
                    return;
                }
            }
        });
        state.waits = Some(Waits {
            batch,
            long: LEAST.max(OPENS * round),
            sends,
            most,
            sending: Vec::new(),
            there: VecDeque::new(),
            soon: 0,
            late: 0,
            first: (Duration::ZERO, 0),
            wave: u32::try_from(state.limit).unwrap_or(u32::MAX),
            lately: Duration::ZERO,
            slower: false,
            makes_room: false,
            watch: watch.abort_handle(),
        });
    }
    /// See which uploads of the `batch` are there by now. Returns whether it goes on.
    fn see_waiting(&self, batch: u64, is_there: impl Fn(&UploadInFlight) -> bool) -> bool {
        let sending = match self.state.lock().unwrap().waits_of(batch) {
            Some(waits) => std::mem::take(&mut waits.sending),
            None => return false,
        };
        // Asking about many connections takes a while.
        let (there, mut sending): (Vec<_>, Vec<_>) =
            sending.into_iter().partition(|one| is_there(&one.upload));
        sending.retain(Sending::goes_on);
        let mut state = self.state.lock().unwrap();
        let (now, limit) = (Instant::now(), state.limit);
        // What is measured goes by how many count.
        state.advance(now);
        let Some(waits) = state.waits_of(batch) else {
            return false;
        };
        waits.sending.append(&mut sending);
        waits.arrive(&there, now);
        waits.judge(now);
        self.publish(&mut state, limit, now);
        true
    }
    pub fn leaves_out(&self) -> bool {
        self.state.lock().unwrap().waits.is_some()
    }
    /// How many more objects may be in progress than otherwise, as so many wait.
    pub fn waiting(&self) -> usize {
        self.state.lock().unwrap().waiting()
    }
}

// Only Linux tells what the service has.
#[cfg(all(test, target_os = "linux"))]
mod tests;
