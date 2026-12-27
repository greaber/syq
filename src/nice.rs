//! Giving way to others that want the line (`--resource-limits nice=N`).
//!
//! When programs together send more than a line carries, packets queue in front of
//! it, and everything takes longer to arrive. So a nice copy asks the other end for
//! an answer again and again, and sees how much longer that takes than it did at
//! best. That is the queue. An explicit path measures each data connection in
//! place (`link`). Other copies measure over an extra session on their SSH login, and
//! soon over another login if their data goes over SSH as well.
//!
//! From that, `pacer` decides how fast the copy may send. That is the rate of the budget
//! that all its senders share (`bwlimit::transport`), so it does the same over UDP, TCP
//! and SSH.
//!
//! It cannot see others where no packets queue for long, as with a router that has room
//! for only a few, or where every connection has a queue of its own. Linux gives them
//! those in front of a computer's own network card. There, `pacer` looks at how much the
//! card at the sending end sends in all.

pub(crate) mod link;
mod pacer;

use crate::bwlimit::transport::{counts, MOST_LATE};
use crate::conn::{Conn as _, RemoteSpec, TransportPacing, WorkerSetups};
use crate::proto::{Request, Response};
use crate::server::interfaces::DataPort;
use anyhow::{bail, Context, Result};
use pacer::{Look, Pacer, Time, SECOND, UNANSWERED};
use std::collections::VecDeque;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;

pub(crate) use pacer::START;

/// What others had queueing when the copy began, it takes for a part of the way, until there is
/// no queue for a moment. If they use BBR, that can take ten seconds.
const UNSURE: Time = 10 * SECOND;

/// For messages: this machine's own clock.
pub(crate) fn clock() -> Time {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is valid for the call to fill in.
    let result = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) };
    assert_eq!(result, 0);
    time.tv_sec as Time * SECOND + time.tv_nsec as Time / 1000
}

/// Keep the senders of `pacing` to what others leave, until its copy ends.
pub(crate) fn give_way(
    spec: &RemoteSpec,
    pacing: TransportPacing,
    nice: u8,
    limit: Option<u64>,
    setups: Arc<WorkerSetups>,
) {
    let (label, quiet) = (spec.label(), spec.quiet);
    let uses_ssh = spec.uses_ssh();
    let spec = spec.lent();
    let budget = pacing.budget.clone();
    if !pacing.remote_sender && spec.can_share_login() {
        // What came before may have taken longer than that waits.
        budget.start_gently();
    }
    let explain = move |error: anyhow::Error| {
        if !quiet || crate::output::debug() {
            crate::output::diagnostic!(
                "syq: {label}: cannot tell when others need the line, so this copy does not give way to them ({error:#})"
            );
        }
    };
    let failed = explain.clone();
    let (scheduler, copy) = (pacing.scheduler.clone(), setups.clone());
    let is_over = move || {
        let scheduler = scheduler.upgrade();
        copy.cancelled() || scheduler.is_none_or(|copy| copy.is_aborted() || copy.finished())
    };
    let run = move || {
        let result = pace(spec, &pacing, nice, limit, &setups, uses_ssh, &is_over);
        if !pacing.remote_sender {
            // Nothing slows the copy down any more. The other end sees to that itself.
            pacing.budget.release();
        }
        if let (Err(error), false) = (result, is_over()) {
            // What ends syq may have ended the session as well.
            crate::process::termination::wait_if_terminating();
            explain(error);
        }
    };
    let thread = std::thread::Builder::new().name("syq-nice".into());
    if let Err(error) = thread.spawn(run) {
        budget.release();
        failed(error.into());
    }
}

fn pace(
    spec: RemoteSpec,
    pacing: &TransportPacing,
    nice: u8,
    limit: Option<u64>,
    setups: &Arc<WorkerSetups>,
    uses_ssh: impl Fn() -> bool,
    is_over: &impl Fn() -> bool,
) -> Result<()> {
    let session = spec.connect_pacer(pacing, setups);
    let mut session = session.context("the server's login takes no other session")?;
    session.detach();
    // The network interface through which the data goes, if this end sends it.
    let mut own_port = DataPort::default();
    let mut may_go_over_ssh = !pacing.remote_sender;
    // Another session that is to take the place of this one, once it is there.
    let mut another = None;
    let began = clock();
    let mut pacer = Pacer::new(nice, limit);
    let mut rate = None;
    let mut asked = VecDeque::new();
    let mut asked_at = 0;
    let mut received_there = 0;
    // How long it has waited in vain. A copy that was stopped has not waited meanwhile.
    let mut silence = 0;
    while !is_over() {
        if may_go_over_ssh && pacing.budget.sends_somewhere() {
            spec.tell_where_ssh_goes(&pacing.budget);
            may_go_over_ssh = false;
        }
        // A test makes this shorter as well.
        let is_sure = clock() >= began + UNSURE.min(counts().as_micros() as Time);
        // Before some data goes anywhere, it is not known which way it will go.
        let has_data = pacing.budget.sent() > 0 || arrived(pacing, received_there) > 0;
        if another.is_none() && is_sure && has_data && uses_ssh() {
            // SSH can have much of the copy's data waiting, above all where packets get lost.
            // Messages on the same login wait behind that, however much room the line has. That
            // is as well at first: others may keep a queue full that the copy cannot see yet, and
            // as long as its messages wait, it leaves them the line.
            let (found, is_there) = std::sync::mpsc::channel();
            if let Some(login) = spec.separate_pacer_login(pacing) {
                let thread = std::thread::Builder::new().name("syq-nice-login".into());
                drop(thread.spawn(move || drop(found.send(login()))));
            }
            another = Some(is_there);
        }
        match another.as_ref().and_then(|another| another.try_recv().ok()) {
            Some(Ok(separate)) => {
                session = separate;
                asked.clear();
                (asked_at, silence) = (0, 0);
                pacer.start_over();
            }
            Some(Err(error)) if crate::output::debug() => {
                let label = spec.label();
                crate::output::diagnostic!(
                    "syq: {label}: no login of its own to see how full the line is: {error:#}"
                );
            }
            _ => {}
        }
        let now = clock();
        if now >= asked_at + pacer.interval() {
            asked_at = now;
            if asked.len() < UNANSWERED {
                // Only the budget at the other end needs to be told.
                let rate = rate.filter(|_| pacing.remote_sender);
                session.send(Request::Pace { rate })?;
                asked.push_back((now, pacing.budget.sent()));
            }
        }
        let before = now;
        let wait = (asked_at + pacer.interval()).saturating_sub(now).max(1);
        let answer = session.receive_within(Duration::from_micros(wait))?;
        // In this order, it does not seem to have come sooner than it did if this thread has
        // to pause in between. The shortest trip counts for a minute.
        let since = answer.as_ref().map(|(_, came)| came.elapsed());
        let now = clock();
        let paced = match answer {
            Some((
                Response::Paced {
                    at,
                    sent,
                    received,
                    port,
                },
                _,
            )) => {
                silence = 0;
                received_there = received;
                let (left, sent_here) = asked.pop_front().context("an answer to nothing")?;
                let came = now.saturating_sub(since.unwrap_or_default().as_micros() as Time);
                let (there, back) = (at as i64 - left as i64, came as i64 - at as i64);
                let arrived = arrived(pacing, received);
                let port = match pacing.remote_sender {
                    true => port,
                    false => own_port.read(&pacing.budget),
                };
                pacer.port_shows(port.map(|(sent, speed)| {
                    // What this end tells was so now, and what the other one tells `at` then.
                    let (at, arrived_at) = match pacing.remote_sender {
                        true => (at, now),
                        false => (now, at),
                    };
                    let look = Look {
                        at,
                        sent,
                        arrived_at,
                        arrived,
                    };
                    (speed, look)
                }));
                Some(match pacing.remote_sender {
                    true => pacer.answered(now, came, back, there, sent, arrived),
                    false => pacer.answered(now, at, there, back, sent_here, arrived),
                })
            }
            Some((other, _)) => bail!("unexpected answer {other:?}"),
            None => {
                silence += (now - before).min(wait + MOST_LATE.as_micros() as Time);
                if u128::from(silence) > counts().as_micros() {
                    bail!("no answer for {} seconds", counts().as_secs());
                }
                asked.front().and_then(|(left, _)| {
                    pacer.unanswered(now, now - left, arrived(pacing, received_there))
                })
            }
        };
        if let Some(paced) = paced {
            rate = Some(paced);
            if !pacing.remote_sender {
                pacing.budget.follow(paced);
            }
        }
    }
    Ok(())
}

/// How many bytes of the copy have arrived where they go.
fn arrived(pacing: &TransportPacing, received_there: u64) -> u64 {
    match &pacing.activity {
        Some(received) if pacing.remote_sender => received.load(Relaxed),
        _ => received_there,
    }
}

#[cfg(test)]
mod tests {
    /// These may only do what was approved, for which the session has no approval.
    #[test]
    fn copies_that_others_approve_cannot_be_nice() {
        use crate::destination::{check_to_named, forward, pull};
        let parse = |route: &str, nice| {
            let words = format!("cp {route} --resource-limits nice={nice}");
            let words = words.split(' ').map(|word| word.as_bytes().to_vec());
            crate::approval_command::parse(&words.collect::<Vec<_>>()).unwrap()
        };
        type Check = fn(&crate::cli::Args) -> anyhow::Result<()>;
        let checks: [(&str, Check); 3] = [
            ("file --to @laptop --into copy", check_to_named),
            ("file --to server --into copy", |args| {
                forward::eligible_target(args).map(drop)
            }),
            ("--from @laptop file --into copy", |args| {
                pull::source_request(args, None).map(drop)
            }),
        ];
        for (route, check) in checks {
            check(&parse(route, 0)).unwrap();
            let error = check(&parse(route, 1)).unwrap_err().to_string();
            assert!(error.contains("nice is not available for"), "{error}");
        }
    }
}
