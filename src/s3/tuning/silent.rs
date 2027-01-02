//! Second attempts at new files that the service does not answer.
//!
//! Services sometimes have all of an upload, and answer it only seconds or minutes later, or
//! never. Another attempt is answered at once, even at the same file. So once a copy only waits
//! for such files, which is mostly at its end, they get one beside the first.
//!
//! Both bring the same contents. But the first one can still be stored after the second, and even
//! after the copy has ended, and must not replace what somebody else has written since. So this is
//! only for files that were not there, and only where the service itself refuses an upload once
//! something has its name ([`Options::keeps_what_is_there`]). Then at most one of the two is ever
//! stored. Parts need no such condition (`overdue`).
use super::{
    super::{
        client::{Answers, Doubled, Next, NoAnswer, PART_TIMEOUT},
        retry::permanent,
        stall,
        upload_send::goes_again,
    },
    overdue::{Report, SECOND_TRY, TRIES},
    Budget, Permit, State,
};
use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use aws_smithy_runtime_api::client::{orchestrator::HttpResponse, result::ConnectorError};
use std::{
    future::Future,
    pin::pin,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
    time::Duration,
};
use tokio::time::Instant;

/// A file gets another attempt if the service has had it for so many times as long as it usually
/// takes to answer one, and for at least this.
const WAITS: u32 = 10;
const LEAST: Duration = Duration::from_secs(1);
/// The same as long as nobody knows what is usual, as for a single file.
const UNKNOWN: Duration = Duration::from_secs(5);
/// One that is not larger may always come twice, and others only as `overdue` says.
const SMALL: u64 = 16 << 20;
/// How often to look whether the service has a file. Most are done by then.
const LOOKS: Duration = Duration::from_millis(250);
/// So many second attempts at a time.
const MOST: usize = 3;

/// What a budget knows of new files.
#[derive(Default)]
pub(super) struct Silent {
    answers: Answers,
    /// The second attempts under way, and whether there has been any.
    seconds: usize,
    came_twice: bool,
    /// When somebody has last looked whether the copy only waits for such files, and whether it
    /// does.
    looked: Option<(Instant, bool)>,
}

impl Silent {
    /// Forget the last batch, except for the second attempts that it left in flight.
    pub fn restart(&mut self) {
        *self = Self {
            seconds: self.seconds,
            ..Self::default()
        };
    }
}

type Sent<O, E> = anyhow::Result<Result<O, SdkError<E, HttpResponse>>>;

impl Permit {
    /// Upload a whole file of `length` bytes with calls of `send`. `if_new` if the service stores
    /// it only if it has none of that name. Then it can have a second attempt beside the first. If
    /// it is refused, something has the name by now, and that may be an earlier attempt at it.
    pub async fn upload_file<O, E, F>(
        &self,
        length: u64,
        if_new: bool,
        send: impl Fn(Report) -> F,
    ) -> Sent<O, E>
    where
        E: ProvideErrorMetadata,
        F: Future<Output = Sent<O, E>>,
    {
        let (budget, tries) = (&self.turn.budget, stall::Tries::default());
        let began = Instant::now();
        let first = TRIES.scope(tries.clone(), self.upload(length, None, &send));
        tokio::pin!(first);
        if !if_new {
            return first.await;
        }
        let mut wait = Wait {
            budget,
            doubled: Doubled::current().unwrap_or(Doubled(u32::MAX)),
            next: Next::current(),
            tries: &tries,
            length,
            missing: began,
            looks: 0,
            had_second: false,
        };
        let is_last = wait.next == Next::Nothing;
        let counted = tokio::select! {
            biased;
            result = &mut first => {
                if matches!(result, Ok(Ok(_))) {
                    budget.new_file_waited(length, wait.at_most());
                }
                return result;
            }
            end = wait.ends() => match end {
                Ended::SecondBegins(second) => second,
                Ended::GivenUp(waited) => return given_up(waited),
            },
        };
        let has_slot = AtomicBool::new(false);
        let second = Box::pin(async {
            // Only until it has its answer, as the first one may still wait for its own.
            let mut counted = counted;
            let slot = counted.slot.take().expect("it has just begun");
            slot.turn.enter_shared().await;
            has_slot.store(true, Relaxed);
            let sending = SECOND_TRY.scope((), send(Report::default()));
            let result = slot.run(TRIES.scope(tries.clone(), sending)).await;
            let helped = match &result {
                Ok(Ok(_)) => true,
                Ok(Err(error)) => has_taken_name(error),
                Err(_) => false,
            };
            if helped {
                counted.helped();
            }
            result
        });
        let both = async {
            tokio::pin!(second);
            tokio::select! {
                biased;
                result = &mut first => match result {
                    // Without a slot, the second one might wait for the one that this one has.
                    Ok(Err(error)) if has_slot.load(Relaxed) && !permanent(&error) => {
                        ("second", match goes_again(&error) {
                            true => second.await,
                            false => or_soon(error, second).await,
                        })
                    }
                    _ => ("first", result),
                },
                result = &mut second => match result {
                    // Another retry comes after a pause, and is better than one that is silent. But
                    // that is better than none.
                    Ok(Err(error)) if goes_again(&error) => match is_last {
                        true => ("first", first.await),
                        false => ("second", Ok(Err(error))),
                    },
                    Ok(Err(error)) if !permanent(&error) => ("first", or_soon(error, first).await),
                    // An error on this side, such as a file that has changed, ends both.
                    _ => ("second", result),
                },
            }
        };
        let (last, result) = tokio::select! {
            biased;
            result = both => result,
            end = wait.ends() => match end {
                Ended::SecondBegins(_) => unreachable!("it has one"),
                Ended::GivenUp(waited) => ("none", given_up(waited)),
            },
        };
        if last == "second" && matches!(result, Ok(Ok(_))) {
            budget.new_file_waited(length, wait.at_most());
        }
        crate::s3::diagnostics::record(serde_json::json!({
            "phase": "file_sent_twice",
            "bytes": length,
            "last_answer": last,
            "stored": matches!(result, Ok(Ok(_))),
            "elapsed_s": began.elapsed().as_secs_f64(),
        }));
        result
    }
}
/// This `error` is what came of one attempt at an upload, unless the `other` one was stored. Most
/// often, that was a moment ago, and its answer comes now. What goes wrong on this side counts more.
async fn or_soon<O, E>(
    error: SdkError<E, HttpResponse>,
    other: impl Future<Output = Sent<O, E>>,
) -> Sent<O, E> {
    match tokio::time::timeout(LEAST, other).await {
        Ok(Ok(Err(other))) if !permanent(&other) => Ok(Err(error)),
        Ok(result) => result,
        Err(_) => Ok(Err(error)),
    }
}
/// The service has not answered for so long.
fn given_up<O, E>(waited: Duration) -> Sent<O, E> {
    stall::failed(stall::Failure::TIMEOUT);
    super::attempted(None, Duration::ZERO);
    let error = ConnectorError::timeout(NoAnswer::After(waited).into());
    Ok(Err(SdkError::dispatch_failure(error)))
}
/// Whether the service did not store an upload because something has its name by now.
pub(in crate::s3) fn has_taken_name<E>(error: &SdkError<E, HttpResponse>) -> bool {
    let response = error.raw_response();
    response.is_some_and(|response| response.status().as_u16() == 412)
}

/// What a file has waited for its answer until.
enum Ended {
    SecondBegins(Second),
    /// It had better fail, after so long.
    GivenUp(Duration),
}
/// How long a file waits for its answer.
struct Wait<'a> {
    budget: &'a Arc<Budget>,
    doubled: Doubled,
    next: Next,
    tries: &'a stall::Tries,
    length: u64,
    /// When the service was last seen not to have all of it, or when the second attempt began.
    missing: Instant,
    /// How often it was seen to have it since then, or since the second attempt began. Count looks
    /// rather than time, which also passes while this process is paused.
    looks: u32,
    had_second: bool,
}
impl Wait<'_> {
    /// The service has had it for at least as long.
    fn waited(&self) -> Duration {
        LOOKS * self.looks.saturating_sub(1)
    }
    /// And for no longer than this.
    fn at_most(&self) -> Duration {
        self.missing.elapsed().min(LOOKS * (self.looks + 1))
    }
    async fn ends(&mut self) -> Ended {
        let mut look = pin!(tokio::time::sleep(LOOKS));
        loop {
            let may_be_next = !self.had_second && self.waited() >= LEAST;
            tokio::select! {
                () = &mut look => {
                    look.as_mut().reset(Instant::now() + LOOKS);
                    if !self.tries.are_there() {
                        (self.missing, self.looks) = (Instant::now(), 0);
                        continue;
                    }
                    self.looks += 1;
                    if self.gives_up() {
                        return Ended::GivenUp(self.waited());
                    }
                }
                () = self.budget.second_done.notified(), if may_be_next => {}
            }
            if self.had_second {
                continue;
            }
            if let Some(second) = self.budget.begins_second(self.length, self.waited()) {
                (self.had_second, self.missing, self.looks) = (true, Instant::now(), 0);
                return Ended::SecondBegins(second);
            }
        }
    }
    /// Whether it has waited for so long that it counts as failed. That is the same as for a part.
    fn gives_up(&self) -> bool {
        let waited = self.waited();
        if waited < PART_TIMEOUT {
            return false;
        }
        let answers = &self.budget.state.lock().unwrap().silent.answers;
        let over =
            self.next == Next::OtherWay || waited >= answers.limit(self.length, self.doubled);
        if over {
            answers.add(self.length, waited);
        }
        over
    }
}
/// A second attempt while it is under way.
struct Second {
    budget: Arc<Budget>,
    /// Until it is sent.
    slot: Option<Permit>,
    /// The bytes that it has of what uploads may send in vain. None if it is the one that may
    /// always go.
    vain: Option<u64>,
}
impl Second {
    /// The service has stored it, or says that it has the first one. So it was not in vain, and the
    /// next one may go.
    fn helped(&self) {
        let mut state = self.budget.state.lock().unwrap();
        match self.vain {
            Some(bytes) => state.overdue.was_not_in_vain(bytes),
            None => state.silent.came_twice = false,
        }
    }
}
impl Drop for Second {
    fn drop(&mut self) {
        self.budget.state.lock().unwrap().silent.seconds -= 1;
        self.budget.second_done.notify_waiters();
    }
}
impl State {
    /// The limit says how many requests pay, and a silent one sends nothing. But it may be the
    /// user's own.
    fn may_exceed_limit(&self) -> bool {
        let control = self.control.as_ref();
        control.is_some_and(|control| control.ceiling.is_none())
    }
    /// How many silent files have a second attempt beside them, for which they make room. If as
    /// many were silent as may be in flight, there would be none for it.
    pub(super) fn silent_ones(&self) -> usize {
        match self.may_exceed_limit() {
            true => self.silent.seconds,
            false => 0,
        }
    }
}
impl Budget {
    /// The service has answered one of `length` bytes within `took` once it had all of it.
    fn new_file_waited(&self, length: u64, took: Duration) {
        let mut state = self.state.lock().unwrap();
        state.overdue.sent(length);
        state.silent.answers.add(length, took);
    }
    /// A file of `length` bytes that has `waited` so long for its answer gets another attempt now,
    /// if it may.
    fn begins_second(self: &Arc<Self>, length: u64, waited: Duration) -> Option<Second> {
        if waited < LEAST || self.job.get().is_none() {
            return None;
        }
        let mut state = self.state.lock().unwrap();
        let has_room = state.may_exceed_limit() || state.counted() < state.limit;
        let has_room = has_room && state.silent.seconds < MOST;
        let may = state.control.is_some() && state.pressure.is_none();
        let (affords, small) = (state.overdue.affords(length), length <= SMALL);
        if !(has_room && may && (affords || small && !state.silent.came_twice)) {
            return None;
        }
        let usual = state.silent.answers.usual(length);
        if waited < usual.map_or(UNKNOWN, |usual| usual * WAITS) {
            return None;
        }
        // While others go on beside it, it holds nothing up. That takes a look at each of their
        // connections, so all files share what one of them finds.
        let now = Instant::now();
        let looked = state.silent.looked.filter(|(at, _)| now - *at < LOOKS);
        let (at, only) = looked.unwrap_or_else(|| (now, stall::only_unanswered().is_some()));
        state.silent.looked = Some((at, only));
        if !only {
            return None;
        }
        match affords {
            true => state.overdue.sends_again(length),
            false => state.silent.came_twice = true,
        }
        state.silent.seconds += 1;
        crate::s3::diagnostics::record(serde_json::json!({
            "phase": "file_unanswered",
            "bytes": length,
            "waited_s": waited.as_secs_f64(),
            "usual_s": usual.map(|usual| usual.as_secs_f64()),
        }));
        // Another file must not get the room that the first attempt makes. If all in flight are
        // silent, it would take long until there is some again.
        state.advance(now);
        let mut slot = self.admit(&mut state, now);
        // The first one counts as the request.
        slot.unused = true;
        drop(state);
        Some(Second {
            budget: self.clone(),
            slot: Some(slot),
            vain: affords.then_some(length),
        })
    }
}

#[cfg(test)]
mod tests;
