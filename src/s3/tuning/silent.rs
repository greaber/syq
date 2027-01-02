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
        stall,
        transfer::retryable,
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
/// takes to send and answer one, and for at least this.
const WAITS: u32 = 10;
const LEAST: Duration = Duration::from_secs(1);
/// The same as long as nobody knows what is usual, as for a single file.
const UNKNOWN: Duration = Duration::from_secs(5);
/// One that is not larger may always come twice, and others only as `overdue` says.
const SMALL: u64 = 16 << 20;
/// How often to look whether it is. Most files are done by then.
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
            there: None,
            second: None,
        };
        tokio::select! {
            biased;
            result = &mut first => {
                if matches!(result, Ok(Ok(_))) {
                    budget.new_file_took(length, began.elapsed());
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
                    Err(_) | Ok(Err(_)) if has_slot.load(Relaxed) => {
                        ("second", or_other(result, second).await)
                    }
                    _ => ("first", result),
                },
                result = &mut second => match result {
                    Ok(Ok(_)) => ("second", result),
                    // The next one comes after a pause. It is better than one that is silent.
                    Ok(Err(error)) if !has_taken_name(&error) && retryable(&error) => {
                        ("second", Ok(Err(error)))
                    }
                    _ => ("first", or_other(result, first).await),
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
/// What came of an upload of which one attempt has failed with this `result`, while the `other` one
/// goes on.
async fn or_other<O, E>(result: Sent<O, E>, other: impl Future<Output = Sent<O, E>>) -> Sent<O, E> {
    let Ok(Err(error)) = result else {
        return other.await;
    };
    if !has_taken_name(&error) {
        return other.await;
    }
    // Most often, the other one was stored a moment ago, and its answer comes now.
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
/// Whether the service did not store an upload because something has its name by now, or is being
/// stored under it at the same time.
pub(in crate::s3) fn has_taken_name<E>(error: &SdkError<E, HttpResponse>) -> bool {
    let response = error.raw_response();
    response.is_some_and(|response| matches!(response.status().as_u16(), 409 | 412))
}

/// How long a file waits for its answer.
struct Wait<'a> {
    budget: &'a Arc<Budget>,
    doubled: Doubled,
    tries: &'a stall::Tries,
    length: u64,
    /// Since when the service has had all of it, or since the second attempt began.
    there: Option<Instant>,
    /// Counts the second attempt while it is under way.
    second: Option<Second>,
}
impl Wait<'_> {
    /// Completes once the file is to have a second attempt, or once it has waited for so long that
    /// it had better fail.
    async fn ends(&mut self) -> Option<GivenUp> {
        loop {
            tokio::time::sleep(LOOKS).await;
            if !self.tries.are_there() {
                self.there = None;
                continue;
            }
            let waited = self.there.get_or_insert_with(Instant::now).elapsed();
            if self.budget.gives_up(self.length, waited, self.doubled) {
                return Some(GivenUp(waited));
            }
            if self.second.is_none() && self.budget.begins_second(self.length, waited) {
                self.second = Some(Second(self.budget.clone()));
                self.there = None;
                return None;
            }
        }
    }
}
struct Second(Arc<Budget>);
impl Drop for Second {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().silent.seconds -= 1;
    }
}
impl Budget {
    fn new_file_took(&self, length: u64, took: Duration) {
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
        // While others go on beside it, it holds nothing up.
        if waited < LEAST || self.job.get().is_none() || stall::only_unanswered().is_none() {
            return false;
        }
        let mut state = self.state.lock().unwrap();
        let usual = state.silent.answers.usual(length);
        let wait = usual.map_or(UNKNOWN, |usual| usual * WAITS);
        let has_room = state.silent.seconds < MOST && state.counted() < state.limit;
        let may = state.control.is_some() && state.pressure.is_none();
        if !(waited >= wait && has_room && may) {
            return false;
        }
        let first = length <= SMALL && !std::mem::replace(&mut state.silent.came_twice, true);
        if !(state.overdue.sends_again(length) || first) {
            return false;
        }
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
