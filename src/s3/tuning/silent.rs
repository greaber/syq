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
        client::{Answers, Doubled, NoAnswer},
        retry::permanent,
        stall,
        upload_send::goes_again,
    },
    overdue::{Report, SECOND_TRY, TRIES},
    Budget, Permit,
};
use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use aws_smithy_runtime_api::client::{orchestrator::HttpResponse, result::ConnectorError};
use std::{
    future::Future,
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
            tries: &tries,
            length,
            missing: began,
            looks: 0,
            second: None,
        };
        let is_last = wait.doubled == Doubled(u32::MAX);
        tokio::select! {
            biased;
            result = &mut first => {
                if matches!(result, Ok(Ok(_))) {
                    budget.new_file_waited(length, wait.missing.elapsed());
                }
                return result;
            }
            end = wait.ends() => if let Some(given_up) = end {
                return given_up.into();
            }
        }
        let has_slot = AtomicBool::new(false);
        let second = Box::pin(async {
            let mut slot = budget.acquire().await;
            has_slot.store(true, Relaxed);
            // The first one counts as the request.
            slot.unused = true;
            let sending = SECOND_TRY.scope((), send(Report::default()));
            slot.run(TRIES.scope(tries.clone(), sending)).await
        });
        let both = async {
            tokio::pin!(second);
            tokio::select! {
                biased;
                result = &mut first => match result {
                    // Without a slot, the second one might wait for the one that this one has.
                    Ok(Err(error)) if has_slot.load(Relaxed) && !permanent(&error) => {
                        ("second", match has_taken_name(&error) {
                            true => or_soon(error, second).await,
                            false => second.await,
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
            end = wait.ends() => ("none", end.map_or_else(|| unreachable!("it has one"), Into::into)),
        };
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
/// often, that was a moment ago, and its answer comes now.
async fn or_soon<O, E>(
    error: SdkError<E, HttpResponse>,
    other: impl Future<Output = Sent<O, E>>,
) -> Sent<O, E> {
    match tokio::time::timeout(LEAST, other).await {
        Ok(Ok(Ok(stored))) => Ok(Ok(stored)),
        _ => Ok(Err(error)),
    }
}
/// The service has not answered for so long.
struct GivenUp(Duration);
impl<O, E> From<GivenUp> for Sent<O, E> {
    fn from(GivenUp(waited): GivenUp) -> Self {
        stall::failed(stall::Failure::TIMEOUT);
        super::attempted(None, Duration::ZERO);
        let error = ConnectorError::timeout(NoAnswer::After(waited).into());
        Ok(Err(SdkError::dispatch_failure(error)))
    }
}
/// Whether the service did not store an upload because something has its name by now.
pub(in crate::s3) fn has_taken_name<E>(error: &SdkError<E, HttpResponse>) -> bool {
    let response = error.raw_response();
    response.is_some_and(|response| response.status().as_u16() == 412)
}

/// How long a file waits for its answer.
struct Wait<'a> {
    budget: &'a Arc<Budget>,
    doubled: Doubled,
    tries: &'a stall::Tries,
    length: u64,
    /// When the service was last seen not to have all of it. It has had it for no longer.
    missing: Instant,
    /// How often it was seen to have it since then, or since the second attempt began. Count looks
    /// rather than time, which also passes while this process is paused.
    looks: u32,
    /// Counts the second attempt while it is under way.
    second: Option<Second>,
}
impl Wait<'_> {
    /// The service has had it for at least as long.
    fn waited(&self) -> Duration {
        LOOKS * self.looks.saturating_sub(1)
    }
    /// Completes once the file is to have a second attempt, or once it has waited for so long that
    /// it had better fail.
    async fn ends(&mut self) -> Option<GivenUp> {
        loop {
            let may_be_next = self.second.is_none() && self.waited() >= LEAST;
            tokio::select! {
                () = tokio::time::sleep(LOOKS) => {
                    if !self.tries.are_there() {
                        (self.missing, self.looks) = (Instant::now(), 0);
                        continue;
                    }
                    self.looks += 1;
                }
                () = self.budget.second_done.notified(), if may_be_next => {}
            }
            let waited = self.waited();
            if self.budget.gives_up(self.length, waited, self.doubled) {
                return Some(GivenUp(waited));
            }
            if self.second.is_none() && self.budget.begins_second(self.length, waited) {
                self.second = Some(Second(self.budget.clone()));
                self.looks = 0;
                return None;
            }
        }
    }
}
struct Second(Arc<Budget>);
impl Drop for Second {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().silent.seconds -= 1;
        self.0.second_done.notify_waiters();
    }
}
impl Budget {
    /// The service has answered one of `length` bytes within `took` once it had all of it.
    fn new_file_waited(&self, length: u64, took: Duration) {
        let mut state = self.state.lock().unwrap();
        state.overdue.sent(length);
        state.silent.answers.add(length, took);
    }
    /// Whether a file of `length` bytes that has `waited` so long for its answer counts as failed.
    /// The time for that is the same as for a part.
    fn gives_up(&self, length: u64, waited: Duration, doubled: Doubled) -> bool {
        let answers = &self.state.lock().unwrap().silent.answers;
        let over = waited >= answers.limit(length, doubled);
        if over {
            answers.add(length, waited);
        }
        over
    }
    /// Whether a file of `length` bytes that has `waited` so long for its answer gets another
    /// attempt now.
    fn begins_second(&self, length: u64, waited: Duration) -> bool {
        if waited < LEAST || self.job.get().is_none() {
            return false;
        }
        let mut state = self.state.lock().unwrap();
        let has_room = state.silent.seconds < MOST && state.counted() < state.limit;
        let may = state.control.is_some() && state.pressure.is_none();
        let (affords, small) = (state.overdue.affords(length), length <= SMALL);
        if !(has_room && may && (affords || small && !state.silent.came_twice)) {
            return false;
        }
        let usual = state.silent.answers.usual(length);
        if waited < usual.map_or(UNKNOWN, |usual| usual * WAITS) {
            return false;
        }
        // While others go on beside it, it holds nothing up. That takes a look at each of their
        // connections, so all files share what one of them finds.
        let now = Instant::now();
        let looked = state.silent.looked.filter(|(at, _)| now - *at < LOOKS);
        let (at, only) = looked.unwrap_or_else(|| (now, stall::only_unanswered().is_some()));
        state.silent.looked = Some((at, only));
        if !only {
            return false;
        }
        if affords {
            state.overdue.sends_again(length);
        }
        state.silent.came_twice |= small;
        state.silent.seconds += 1;
        crate::s3::diagnostics::record(serde_json::json!({
            "phase": "file_unanswered",
            "bytes": length,
            "waited_s": waited.as_secs_f64(),
            "usual_s": usual.map(|usual| usual.as_secs_f64()),
        }));
        true
    }
}

#[cfg(test)]
mod tests;
