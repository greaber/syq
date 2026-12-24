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
        control.send_aborts(self.abandoned())?;
        control.drain()?;
        let connection = &mut *control.connection;
        let depth = self
            .args
            .transfer
            .tuning_options
            .unwrap_or_default()
            .pipeline_depth();
        let limit = depth.min(connection.reply_queue().unwrap_or(1));
        let mut pending = VecDeque::new();
        let result = pump(connection, first, receive, &mut pending, limit, waiting);
        if let Err(error) = &result {
            // An unaccounted-for reply must never be taken as another
            // operation's success. Never replay a possibly published put.
            connection.abandon();
            for answer in pending.into_iter().flatten() {
                let _ = answer.send(Err(format!("{error:#}")));
            }
        }
        result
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
                deliver(pending, reply?.0)?;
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
            connection.send(Request::DescriptorCopy(Operation::Batch(items)))?;
        } else if !pending.is_empty() {
            deliver(pending, connection.recv()?)?;
        }
    }
    while !pending.is_empty() {
        deliver(pending, connection.recv()?)?;
    }
    Ok(())
}
