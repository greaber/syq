//! Coalesce calls on the existing control session. Only this pump reads it
//! while batches are in flight. Yield it regularly for large streams.
use super::{Conn, Request, Response, Session};
use crate::descriptor_copy::{
    batch::{Item, Outcome, ITEMS, WINDOW},
    Operation,
};
use anyhow::{bail, ensure, Context, Result};
use std::collections::VecDeque;
use std::sync::{
    atomic::{AtomicBool, Ordering::Relaxed},
    mpsc, Arc,
};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

type Answer = oneshot::Sender<Result<Outcome, String>>;
pub(super) struct Submission {
    item: Item,
    cancelled: Arc<AtomicBool>,
    answer: Answer,
}

impl Session {
    pub(crate) async fn submit(
        self: &Arc<Self>,
        item: Item,
        cancelled: &Arc<AtomicBool>,
    ) -> Result<Outcome> {
        let (answer, result) = oneshot::channel();
        {
            let mut queue = self.batches.lock().unwrap();
            if queue.is_none() {
                let (send, receive) = mpsc::channel();
                let session = Arc::downgrade(self);
                std::thread::Builder::new()
                    .name("mapping-batches".into())
                    .spawn(move || {
                        while let Ok(first) = receive.recv() {
                            let Some(session) = session.upgrade() else {
                                break;
                            };
                            if let Err(error) = session.batches(first, &receive) {
                                let error = format!("{error:#}");
                                drop(session);
                                for job in receive {
                                    let _ = job.answer.send(Err(error.clone()));
                                }
                                break;
                            }
                        }
                    })?;
                *queue = Some(send);
            }
            queue
                .as_ref()
                .unwrap()
                .send(Submission {
                    item,
                    cancelled: cancelled.clone(),
                    answer,
                })
                .map_err(|_| anyhow::anyhow!("stream batch worker stopped"))?;
        }
        result
            .await
            .context("stream batch worker stopped")?
            .map_err(anyhow::Error::msg)
    }

    fn batches(&self, first: Submission, receive: &mpsc::Receiver<Submission>) -> Result<()> {
        let waiting = || self.waiting.load(Relaxed) != 0;
        let mut control = self
            .turn
            .wait_while(self.control.lock().unwrap(), |_| waiting())
            .unwrap();
        if let Err(error) = control.drain() {
            control.connection.abandon();
            fail([first.answer], &error);
            return Err(error);
        }
        let connection = &mut *control.connection;
        let depth = self
            .args
            .transfer
            .tuning_options
            .unwrap_or_default()
            .pipeline_depth();
        let limit = depth.min(connection.reply_queue().unwrap_or(1));
        let mut pending = VecDeque::new();
        let result = pump(
            connection,
            first,
            receive,
            &mut pending,
            limit,
            waiting,
            || self.abandoned(),
        );
        if let Err(error) = &result {
            // An unaccounted-for reply must never be taken as another
            // operation's success. Never replay a possibly published put.
            connection.abandon();
            fail(pending.into_iter().flatten(), error);
        }
        result
    }
}

fn fail(answers: impl IntoIterator<Item = Answer>, error: &anyhow::Error) {
    let message = format!("{error:#}");
    for answer in answers {
        let _ = answer.send(Err(message.clone()));
    }
}

fn deliver(pending: &mut VecDeque<Vec<Answer>>, response: Response) -> Result<()> {
    let Response::DescriptorBatch(outcomes) = crate::conn::ok(response, "stream batch")? else {
        bail!("unexpected stream batch response");
    };
    ensure!(
        pending
            .front()
            .is_some_and(|group| group.len() == outcomes.len()),
        "stream batch response length mismatch"
    );
    for (answer, outcome) in pending.pop_front().unwrap().into_iter().zip(outcomes) {
        let _ = answer.send(outcome);
    }
    Ok(())
}

fn pump(
    connection: &mut dyn Conn,
    first: Submission,
    receive: &mpsc::Receiver<Submission>,
    pending: &mut VecDeque<Vec<Answer>>,
    limit: usize,
    waiting: impl Fn() -> bool,
    abandoned: impl Fn() -> Vec<u64>,
) -> Result<()> {
    let mut next = Some(first);
    let mut submitted = 0;
    loop {
        if pending.len() == limit {
            deliver(pending, connection.recv()?)?;
        }
        if submitted >= WINDOW || (submitted != 0 && waiting()) {
            break;
        }
        if next.is_none() {
            next = receive.try_recv().ok();
        }
        if next.is_none() && pending.is_empty() {
            break;
        }
        let mut items = Vec::new();
        let mut answers = Vec::new();
        let mut bytes = 0;
        // Send the first group promptly. While the wire is busy, combine
        // new arrivals until a reply comes in or this group fills.
        let until = Instant::now() + Duration::from_millis(20);
        while items.len() < ITEMS && bytes < crate::proto::MAX_FRAME / 2 {
            if !items.is_empty() && waiting() {
                break;
            }
            let job = if let Some(job) = next.take().or_else(|| receive.try_recv().ok()) {
                job
            } else if pending.is_empty() || waiting() || Instant::now() >= until {
                break;
            } else if let Some(reply) = connection.try_recv_with_arrival() {
                if let Err(error) = reply.and_then(|(response, _)| deliver(pending, response)) {
                    // These jobs are no longer in the queue, but their
                    // batch has not joined the pending replies yet.
                    fail(answers, &error);
                    return Err(error);
                }
                continue;
            } else {
                // A range worker can arrive during recv_timeout. Account
                // for this job before checking again whether to yield.
                let Ok(job) = receive.recv_timeout(Duration::from_millis(1)) else {
                    continue;
                };
                job
            };
            if job.cancelled.load(Relaxed) || crate::process::signals::operation_is_cancelled() {
                let _ = job.answer.send(Err("stream cancelled".into()));
                continue;
            }
            bytes += job.item.size_hint();
            items.push(job.item);
            answers.push(job.answer);
        }
        debug_assert!(next.is_none());
        if !items.is_empty() {
            if crate::process::signals::operation_is_cancelled() {
                for answer in answers {
                    let _ = answer.send(Err("stream cancelled".into()));
                }
                break;
            }
            submitted += items.len();
            pending.push_back(answers);
            // Producers can fail while this pump still owns the connection.
            // Return their reservations in the same request as the next
            // group, before its inspections can fill the receiver's table.
            connection.send(Request::DescriptorCopy(Operation::Batch {
                abort: abandoned(),
                items,
            }))?;
        } else if !pending.is_empty() {
            deliver(pending, connection.recv()?)?;
        }
    }
    while !pending.is_empty() {
        deliver(pending, connection.recv()?)?;
    }
    Ok(())
}

#[test]
fn failed_producers_make_room_for_inspections_in_the_same_control_turn() {
    use crate::descriptor_copy::batch::Action;
    let tmp = crate::test_support::tempdir().unwrap();
    let session = super::tests::upload_to(tmp.path());
    session
        .call(Request::CheckOperatorDirectory {
            path: crate::fsops::path_bytes(&tmp.path().join("new")),
            allow_missing: true,
            symlink_policy: crate::proto::OperatorSymlinkPolicy::Refuse,
            require_search: false,
        })
        .unwrap();
    let inspect = |id: usize| {
        let mut item = Item::read_for_test();
        item.path = id.to_string().into_bytes();
        item.placement.in_mapping = true;
        item.placement.existence = crate::cli::Existence::New;
        item.placement.admission = Some(id as u64);
        item.action = Action::Inspect;
        item
    };
    let mut control = session.control.lock().unwrap();
    let connection = &mut *control.connection;
    for start in (0..WINDOW).step_by(ITEMS) {
        let reply = connection
            .call(Request::DescriptorCopy(Operation::Batch {
                abort: vec![],
                items: (start..(start + ITEMS).min(WINDOW)).map(inspect).collect(),
            }))
            .unwrap();
        let Response::DescriptorBatch(replies) = reply else {
            panic!("{reply:?}")
        };
        assert!(replies
            .iter()
            .all(|r| matches!(r, Ok(Outcome::Inspected { skipped: false }))));
    }

    // Holding control keeps this abort queued until the next group is sent.
    session.abandon(0);
    let (_send, receive) = mpsc::channel();
    let (answer, mut result) = oneshot::channel();
    let first = Submission {
        item: inspect(WINDOW),
        cancelled: Arc::default(),
        answer,
    };
    pump(
        connection,
        first,
        &receive,
        &mut VecDeque::new(),
        1,
        || false,
        || session.abandoned(),
    )
    .unwrap();
    assert!(matches!(
        result.try_recv(),
        Ok(Ok(Outcome::Inspected { skipped: false }))
    ));
}

#[test]
fn a_buffered_entry_gets_the_error_from_an_earlier_batch() {
    let (_queue, receive) = mpsc::channel();
    let (sent, _result) = oneshot::channel();
    let mut pending = VecDeque::from([vec![sent]]);
    let (answer, mut result) = oneshot::channel();
    let first = Submission {
        item: Item::read_for_test(),
        cancelled: Arc::default(),
        answer,
    };
    let error = pump(
        &mut super::tests::Unresponsive::default(),
        first,
        &receive,
        &mut pending,
        2,
        || false,
        Vec::new,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "unresponsive helper");
    // As in Session::batches, also finish any group already sent if
    // this thread was descheduled past the coalescing deadline.
    fail(pending.into_iter().flatten(), &error);
    assert_eq!(result.try_recv().unwrap().unwrap_err(), error.to_string());
}

#[test]
fn submission_arriving_while_yielding_still_gets_an_answer() {
    struct Mock {
        waiting: Arc<AtomicBool>,
        queue: mpsc::Sender<Submission>,
        arriving: Option<Submission>,
        replies: VecDeque<Response>,
    }
    impl Conn for Mock {
        fn send(&mut self, req: Request) -> Result<()> {
            let Request::DescriptorCopy(Operation::Batch { items, .. }) = req else {
                panic!("unexpected batch request")
            };
            self.replies.push_back(Response::DescriptorBatch(vec![
                Ok(Outcome::Stream);
                items.len()
            ]));
            Ok(())
        }
        fn recv(&mut self) -> Result<Response> {
            Ok(self.replies.pop_front().unwrap())
        }
        fn try_recv_with_arrival(&mut self) -> Option<Result<(Response, Instant)>> {
            // Both a range worker and a new submission arrive between
            // the non-blocking poll and the timed receive.
            self.waiting.store(true, Relaxed);
            self.queue.send(self.arriving.take().unwrap()).unwrap();
            None
        }
        fn scan(
            &mut self,
            _: &[u8],
            _: Option<&crate::proto::RegisteredPath>,
            _: bool,
            _: &[String],
            _: bool,
            _: &mut dyn FnMut(Vec<crate::proto::Entry>) -> Result<()>,
            _: &mut dyn FnMut(Vec<crate::proto::PathBytes>) -> Result<()>,
            _: &mut dyn FnMut(crate::proto::ScanWarning),
        ) -> Result<u64> {
            unreachable!("stream control does not scan")
        }
        fn native_remove(
            &mut self,
            _: Option<&[u8]>,
            _: Option<&[u8]>,
            _: &[crate::proto::NativeRemoveSelection],
            _: bool,
            _: bool,
            _: usize,
            _: &mut dyn FnMut(Vec<String>) -> Result<()>,
            _: &mut dyn FnMut(Vec<crate::proto::NativeRemoveOutcome>) -> Result<()>,
        ) -> Result<()> {
            unreachable!("stream control does not remove paths")
        }
    }
    let (queue, receive) = mpsc::channel();
    let waiting = Arc::new(AtomicBool::new(false));
    let new = || {
        let (answer, result) = oneshot::channel();
        (
            Submission {
                item: Item::read_for_test(),
                cancelled: Arc::default(),
                answer,
            },
            result,
        )
    };
    let (old, mut old_answer) = new();
    let (first, mut first_answer) = new();
    let (late, mut late_answer) = new();
    let mut connection = Mock {
        waiting: waiting.clone(),
        queue,
        arriving: Some(late),
        replies: VecDeque::from([Response::DescriptorBatch(vec![Ok(Outcome::Stream)])]),
    };
    let mut pending = VecDeque::from([vec![old.answer]]);
    pump(
        &mut connection,
        first,
        &receive,
        &mut pending,
        2,
        || waiting.load(Relaxed),
        Vec::new,
    )
    .unwrap();
    assert!(matches!(old_answer.try_recv(), Ok(Ok(Outcome::Stream))));
    assert!(matches!(first_answer.try_recv(), Ok(Ok(Outcome::Stream))));
    assert!(matches!(late_answer.try_recv(), Ok(Ok(Outcome::Stream))));
}
