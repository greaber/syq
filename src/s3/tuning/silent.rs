//! Second attempts at files that the service does not answer.
//!
//! Services sometimes have all of an upload, and answer it only seconds or minutes later, or
//! never. Another attempt is answered at once, even at the same file. So once a copy only waits
//! for such files, which is mostly at its end, they get one beside the first.
//!
//! Both bring the same contents. But the first one can still be stored after the second, and even
//! after the copy has ended, and then replace what somebody else has written since. So can a retry
//! after a broken connection, but it has to stay rare. So the connection of the other attempt ends
//! as soon as one is answered. Where that costs nothing, the service itself refuses an upload once
//! something has its name ([`Options::keeps_what_is_there`]). And a copy that is to keep what is
//! newer has no second attempts ([`IfSilent`]).
//!
//! The same helps with files that a distant service holds up ([`held_up`]). Many more of them go
//! twice, and only to be faster. So they have to be new, and refused once something has their name.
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

pub(super) mod held_up;

/// A file gets another attempt if the service has had it for so many times as long as it usually
/// takes to answer one, and for at least this. Under load, answers take several times as long as for
/// one file alone. With ten times that, the next attempt mostly came too late to help.
const WAITS: u32 = 4;
const LEAST: Duration = Duration::from_secs(1);
/// The same as long as nobody knows what is usual, as for a single file.
const UNKNOWN: Duration = Duration::from_secs(5);
/// One that is not larger may always come twice, and others only as `overdue` says.
const SMALL: u64 = 16 << 20;
/// How often to look whether the service has a file. Most are done by then.
const LOOKS: Duration = Duration::from_millis(250);
/// After so long, an answer that had begun to come is there, or comes no further.
const COMES: Duration = Duration::from_secs(5);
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

/// What becomes of a whole file that the service has and does not answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::s3) enum IfSilent {
    /// It waits for as long as it takes.
    Waits,
    /// Only a helper knows the connection to the service. Once that gives the file up, the usual
    /// retries follow.
    HelperSees,
    /// It fails after a while, and the usual retries follow.
    GoesAgain,
    /// Before that, it can have a second attempt beside the first.
    GoesTwice,
}

tokio::task_local! {
    static HELPER_SEES: ();
}
/// Whether a helper may give up the whole file that the current task sends.
pub(in crate::s3) fn helper_sees() -> bool {
    HELPER_SEES.try_with(|()| ()).is_ok()
}

impl Permit {
    /// Upload a whole file of `length` bytes with calls of `send`. If the service then refuses it
    /// because something has its name, that may be an earlier attempt at it. It always does so if
    /// the file goes `on_condition`, whatever is there.
    pub async fn upload_file<O, E, F>(
        &self,
        length: u64,
        if_silent: IfSilent,
        on_condition: bool,
        send: impl Fn(Report) -> F,
    ) -> Sent<O, E>
    where
        E: ProvideErrorMetadata,
        F: Future<Output = Sent<O, E>>,
    {
        // All of them count, as each has a connection.
        let _under_way = self.turn.budget.file_under_way();
        let result = match if_silent {
            IfSilent::Waits => self.upload(length, None, &send).await,
            IfSilent::HelperSees => {
                let sent = self.upload(length, None, &send);
                HELPER_SEES.scope((), sent).await
            }
            IfSilent::GoesAgain => self.upload_watched(length, None, &send).await,
            IfSilent::GoesTwice => self.upload_watched(length, Some(on_condition), &send).await,
        };
        if matches!(result, Ok(Ok(_))) {
            self.turn.budget.carried(length);
        }
        result
    }
    /// The same for one that fails if it gets no answer. If it may go twice, `twice` says whether
    /// also if it is only [held up](held_up).
    async fn upload_watched<O, E, F>(
        &self,
        length: u64,
        twice: Option<bool>,
        send: &impl Fn(Report) -> F,
    ) -> Sent<O, E>
    where
        E: ProvideErrorMetadata,
        F: Future<Output = Sent<O, E>>,
    {
        let (budget, tries) = (&self.turn.budget, stall::Tries::default());
        let began = Instant::now();
        let first = TRIES.scope(tries.clone(), self.upload(length, None, send));
        tokio::pin!(first);
        let mut wait = Wait {
            budget,
            doubled: Doubled::current().unwrap_or(Doubled(u32::MAX)),
            next: Next::current(),
            tries: &tries,
            length,
            missing: began,
            looks: 0,
            first_looks: 0,
            has_no_second: twice.is_none(),
            may_go_beside: twice == Some(true),
        };
        let is_last = wait.next == Next::Nothing;
        let counted = tokio::select! {
            biased;
            result = &mut first => {
                if matches!(result, Ok(Ok(_))) {
                    budget.new_file_waited(length, Some(wait.at_most()));
                }
                return result;
            }
            end = wait.ends() => match end {
                Ended::SecondBegins(second) => second,
                Ended::GivenUp(waited) => {
                    tries.end_rest();
                    return given_up(waited);
                }
            },
        };
        let (has_slot, beside) = (AtomicBool::new(false), counted.beside);
        let second = Box::pin(async {
            // Only until it has its answer, as the first one may still wait for its own.
            let mut counted = counted;
            let slot = counted.slot.take().expect("it has just begun");
            slot.turn.enter_shared().await;
            has_slot.store(true, Relaxed);
            let sending = SECOND_TRY.scope(!beside, send(Report::default()));
            let result = slot.run(TRIES.scope(tries.clone(), sending)).await;
            let helped = match &result {
                Ok(Ok(_)) => true,
                Ok(Err(error)) => fails_condition(error),
                Err(_) => false,
            };
            if helped {
                counted.helped();
            }
            result
        });
        let both = async {
            tokio::pin!(second);
            // This comes before either of them is dropped, however this ends.
            let _rest = held_up::EndsRest(&tries);
            tokio::select! {
                biased;
                result = &mut first => match result {
                    Ok(Ok(_)) if beside => {
                        budget.stored_beside(false);
                        ("first", result)
                    }
                    // Without a slot, the second one might wait for the one that this one has.
                    Ok(Err(error)) if has_slot.load(Relaxed) && !permanent(&error) => {
                        ("second", or_other(error, second).await)
                    }
                    _ => ("first", result),
                },
                result = &mut second => match result {
                    Ok(Ok(_)) if beside => {
                        budget.stored_beside(true);
                        ("second", result)
                    }
                    // The first one is well on its way.
                    Ok(Err(_)) if beside => {
                        budget.failed_beside(&tries);
                        ("first", first.await)
                    }
                    // Another retry comes after a pause, and is better than one that is silent. But
                    // that is better than none.
                    Ok(Err(error)) if goes_again(&error) => match is_last {
                        true => ("first", first.await),
                        false => ("second", Ok(Err(error))),
                    },
                    Ok(Err(error)) if !permanent(&error) => ("first", or_other(error, first).await),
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
        if matches!(result, Ok(Ok(_))) {
            let waited = match last {
                // Most of that was for the service to take the file.
                _ if beside => None,
                "first" => Some(LOOKS * (wait.first_looks + 1)),
                _ => Some(wait.at_most()),
            };
            budget.new_file_waited(length, waited);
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
/// This `error` is what came of one attempt at an upload, so it is up to the `other` one. If
/// something has the name, that is mostly the other one. Then it was stored a moment ago, and its
/// answer comes now or never. Any other error says nothing about it. What goes wrong on this side
/// counts more.
async fn or_other<O, E: ProvideErrorMetadata>(
    error: SdkError<E, HttpResponse>,
    other: impl Future<Output = Sent<O, E>>,
) -> Sent<O, E> {
    if !fails_condition(&error) {
        return other.await;
    }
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
/// Whether the service says that the condition of an upload does not hold. It can also say so after
/// an HTTP 200.
pub(in crate::s3) fn fails_condition<E>(error: &SdkError<E, HttpResponse>) -> bool
where
    E: ProvideErrorMetadata,
{
    let response = error.raw_response();
    let code = error.as_service_error().and_then(|error| error.code());
    response.is_some_and(|response| response.status().as_u16() == 412)
        || code == Some("PreconditionFailed")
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
    /// How often since the first attempt was there.
    first_looks: u32,
    /// Any more, or at all.
    has_no_second: bool,
    /// The second attempt can also begin if this one is [held up](held_up).
    may_go_beside: bool,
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
        let mut look_beside = pin!(tokio::time::sleep(held_up::LOOKS));
        let far = self.may_go_beside && self.budget.is_far();
        let mut may_help = far && self.budget.may_help();
        loop {
            let may_be_next = !self.has_no_second && self.waited() >= LEAST;
            tokio::select! {
                () = &mut look => {
                    look.as_mut().reset(Instant::now() + LOOKS);
                    may_help = far && self.budget.may_help();
                    self.first_looks += 1;
                    if !self.tries.are_there() {
                        (self.missing, self.looks) = (Instant::now(), 0);
                        if !self.has_no_second {
                            self.first_looks = 0;
                        }
                        continue;
                    }
                    self.looks += 1;
                    if self.is_too_long() {
                        let waited = self.waited();
                        if self.tries.hear() {
                            // An answer is just coming.
                            look.as_mut().reset(Instant::now() + COMES);
                            continue;
                        }
                        let silent = &self.budget.state.lock().unwrap().silent;
                        silent.answers.add(self.length, waited);
                        return Ended::GivenUp(waited);
                    }
                }
                () = self.budget.second_done.notified(), if may_be_next => {}
                () = self.budget.only_these.notified(), if far && !may_help => {
                    may_help = true;
                    look_beside.as_mut().reset(Instant::now());
                }
                () = &mut look_beside, if may_help && !self.has_no_second => {
                    look_beside.as_mut().reset(Instant::now() + held_up::LOOKS);
                    if let Some(second) = self.budget.begins_beside(self.length, self.tries) {
                        (self.has_no_second, self.missing, self.looks) = (true, Instant::now(), 0);
                        return Ended::SecondBegins(second);
                    }
                }
            }
            if self.has_no_second {
                continue;
            }
            if let Some(second) = self.budget.begins_second(self.length, self.waited()) {
                (self.has_no_second, self.missing, self.looks) = (true, Instant::now(), 0);
                return Ended::SecondBegins(second);
            }
        }
    }
    /// Whether it has waited for so long that it counts as failed. That is the same as for a part.
    fn is_too_long(&self) -> bool {
        let waited = self.waited();
        if waited < PART_TIMEOUT {
            return false;
        }
        let answers = &self.budget.state.lock().unwrap().silent.answers;
        self.next == Next::OtherWay || waited >= answers.limit(self.length, self.doubled)
    }
}
/// A second attempt while it is under way.
struct Second {
    budget: Arc<Budget>,
    /// Until it is sent.
    slot: Option<Permit>,
    /// It goes beside a first attempt that is still being sent, over a connection that is up to
    /// speed.
    beside: bool,
    /// The bytes that it has of what uploads may send in vain, and gives back if it helps. None if
    /// it is the one that may always go.
    vain: Option<u64>,
}
impl Second {
    /// The service has stored it, or says that it has the first one. So it was not in vain, and the
    /// next one may go.
    fn helped(&self) {
        let mut state = self.budget.state.lock().unwrap();
        match self.vain {
            _ if self.beside => {}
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
    /// Whether a silent file may have a second attempt beside it. The limit says how many requests
    /// pay, and the silent one sends nothing. If as many are silent as may be in flight, there is no
    /// room within it. But one that the user has set holds.
    fn has_room_beside(&self, most: usize, now: Instant) -> bool {
        let control = self.control.as_ref();
        let own = control.is_some_and(|control| control.ceiling.is_none());
        self.silent.seconds < most && (own || self.admits(now))
    }
}
impl Budget {
    /// The service has answered one of `length` bytes, within `took` once it had all of it if that
    /// is known.
    fn new_file_waited(&self, length: u64, took: Option<Duration>) {
        let mut state = self.state.lock().unwrap();
        let follows = state.control.is_some();
        state.overdue.sent(length, follows);
        if let Some(took) = took {
            state.silent.answers.add(length, took);
        }
    }
    /// A file of `length` bytes that has `waited` so long for its answer gets another attempt now,
    /// if it may.
    fn begins_second(self: &Arc<Self>, length: u64, waited: Duration) -> Option<Second> {
        if waited < LEAST || self.job.get().is_none() {
            return None;
        }
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        let has_room = state.has_room_beside(MOST, now);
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
        crate::s3::diagnostics::record(serde_json::json!({
            "phase": "file_unanswered",
            "bytes": length,
            "waited_s": waited.as_secs_f64(),
            "usual_s": usual.map(|usual| usual.as_secs_f64()),
        }));
        Some(self.second(&mut state, affords.then_some(length), false))
    }
    fn second(self: &Arc<Self>, state: &mut State, vain: Option<u64>, beside: bool) -> Second {
        state.silent.seconds += 1;
        // At once, as all others in flight may be silent, and would leave no room for it.
        let now = Instant::now();
        state.advance(now);
        let mut slot = self.admit(state, now);
        // The first one counts as the request.
        slot.unused = true;
        Second {
            budget: self.clone(),
            slot: Some(slot),
            beside,
            vain,
        }
    }
}

#[cfg(test)]
mod tests;
