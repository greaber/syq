//! A relay discovers requests while copying. Keep sending new batches on
//! the existing signing session while earlier replies are still in flight.
//! Each batch uses just one of the two grants. Replies arrive in order.
use super::{batches, mapping, write_message, SigningReply, SigningRequest, Unsigned, MAX_MESSAGE};
use crate::s3::MappingRecord;
use anyhow::{bail, ensure, Context, Result};
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::{mpsc, oneshot, watch},
};

#[cfg(test)]
mod tests;

type Reply = oneshot::Sender<String>;
struct Request {
    source: bool,
    unsigned: Unsigned,
    reply: Reply,
}
enum Job {
    Sign(Request),
    More,
    Finish,
}

struct Selection {
    records: Mutex<Option<mpsc::Receiver<MappingRecord>>>,
    failed: watch::Receiver<bool>,
}

#[derive(Clone)]
pub(crate) struct Relay {
    requests: mpsc::Sender<Job>,
    selection: Option<Arc<Selection>>,
    done: watch::Receiver<Option<Result<(), String>>>,
}

impl Relay {
    pub(crate) fn new(socket: std::os::unix::net::UnixStream, mapped: bool) -> Result<Self> {
        socket.set_nonblocking(true)?;
        let mut socket = UnixStream::from_std(socket)?;
        let (requests, incoming) = mpsc::channel(128);
        let (records, selection) = if mapped {
            let (send, receive) = mpsc::channel(mapping::CAPACITY);
            let (stop, failed) = watch::channel(false);
            let selection = Arc::new(Selection {
                records: Mutex::new(Some(receive)),
                failed,
            });
            (Some((send, stop)), Some(selection))
        } else {
            (None, None)
        };
        let (end, done) = watch::channel(None);
        tokio::spawn(async move {
            let (read, write) = socket.split();
            // Limit both the number of unacknowledged batches and their
            // size. A blocked writer must never prevent reading a refusal.
            let (sent, pending) = mpsc::channel(128);
            let run = async {
                tokio::try_join!(
                    receive(read, pending, records),
                    send(write, incoming, sent, mapped)
                )?;
                Ok::<_, anyhow::Error>(())
            };
            tokio::select! {
                _ = end.closed() => (),
                result = run => { end.send_replace(Some(result.map_err(|e| format!("{e:#}")))); }
            }
        });
        Ok(Self {
            requests,
            done,
            selection,
        })
    }

    pub(crate) fn mapping_failure(&self) -> Option<watch::Receiver<bool>> {
        Some(self.selection.as_ref()?.failed.clone())
    }

    /// Called by the mapping reader, outside the async runtime. The
    /// receiver belongs to the plan, even when both signers share it.
    pub(crate) fn read_mapping(
        &self,
        mut send: impl FnMut(MappingRecord) -> Result<()>,
    ) -> Result<()> {
        let selection = self.selection.as_ref().context("missing storage mapping")?;
        let mut records = selection
            .records
            .lock()
            .unwrap()
            .take()
            .context("storage mapping already read")?;
        let mut left = mapping::GROUP;
        loop {
            let record = records.blocking_recv();
            ensure!(
                !*selection.failed.borrow(),
                "could not read the mapping on the initiating machine"
            );
            let record = record.context("storage mapping ended before its last entry")?;
            if matches!(record, MappingRecord::End) {
                return Ok(());
            }
            send(record)?;
            left -= 1;
            if left == 0 {
                self.requests
                    .blocking_send(Job::More)
                    .context("storage mapping disconnected")?;
                left = mapping::GROUP;
            }
        }
    }

    async fn result(&self) -> Result<()> {
        let mut done = self.done.clone();
        let result = done
            .wait_for(Option::is_some)
            .await
            .context("storage signing stopped")?;
        result.as_ref().unwrap().clone().map_err(anyhow::Error::msg)
    }

    pub(crate) async fn sign(&self, source: bool, unsigned: Unsigned) -> Result<String> {
        let (reply, result) = oneshot::channel();
        let request = Request {
            source,
            unsigned,
            reply,
        };
        if self.requests.send(Job::Sign(request)).await.is_ok() {
            // A sender can acquire the last queue permit just before the
            // receiver closes, then enqueue after its final drain. Do not
            // rely on dropping the reply sender to wake every caller.
            tokio::select! {
                biased;
                Ok(url) = result => return Ok(url),
                done = self.result() => done?,
            }
        } else {
            self.result().await?;
        }
        bail!("storage signing has already finished")
    }

    pub(crate) async fn finish(&self) -> Result<()> {
        let _ = self.requests.send(Job::Finish).await;
        self.result().await
    }
}

async fn send(
    mut socket: tokio::net::unix::WriteHalf<'_>,
    mut requests: mpsc::Receiver<Job>,
    sent: mpsc::Sender<Vec<Reply>>,
    mapped: bool,
) -> Result<()> {
    let mut jobs = Vec::new();
    let mut wire = Vec::new();
    if mapped {
        write_message(&mut wire, &SigningRequest::More)?;
        socket
            .write_all(&wire)
            .await
            .context("request the storage mapping")?;
    }
    while requests.recv_many(&mut jobs, 128).await > 0 {
        // Send the first requests immediately. Once the reader already
        // has replies queued behind the current one, give simultaneous
        // callers up to a millisecond to fill a single signing message.
        if sent.capacity() < sent.max_capacity() {
            let until = tokio::time::Instant::now() + std::time::Duration::from_millis(1);
            while jobs.len() < 128 && matches!(jobs.last(), Some(Job::Sign(_))) {
                let room = 128 - jobs.len();
                if !matches!(
                    tokio::time::timeout_at(until, requests.recv_many(&mut jobs, room)).await,
                    Ok(1..)
                ) {
                    break;
                }
            }
        }
        let mut groups = [(Vec::new(), Vec::new()), (Vec::new(), Vec::new())];
        let mut finish = false;
        for job in jobs.drain(..) {
            let request = match job {
                Job::Sign(request) => request,
                Job::More => {
                    wire.clear();
                    write_message(&mut wire, &SigningRequest::More)?;
                    socket
                        .write_all(&wire)
                        .await
                        .context("storage signer disconnected")?;
                    continue;
                }
                Job::Finish => {
                    finish = true;
                    break;
                }
            };
            let (descriptions, replies) = &mut groups[usize::from(request.source)];
            descriptions.push(request.unsigned);
            replies.push(request.reply);
        }
        for (make, (descriptions, replies)) in [SigningRequest::Sign, SigningRequest::SignSource]
            .into_iter()
            .zip(groups)
        {
            let mut replies = replies.into_iter();
            for range in batches(&descriptions, |batch| {
                serde_json::to_vec(&make(batch.to_vec()))
            })? {
                let batch = replies.by_ref().take(range.len()).collect();
                wire.clear();
                write_message(&mut wire, &make(descriptions[range].to_vec()))?;
                sent.send(batch).await.context("storage signing stopped")?;
                socket
                    .write_all(&wire)
                    .await
                    .context("storage signer disconnected")?;
            }
        }
        if finish {
            wire.clear();
            write_message(&mut wire, &SigningRequest::Finish)?;
            sent.send(Vec::new())
                .await
                .context("storage signing stopped")?;
            socket
                .write_all(&wire)
                .await
                .context("storage signer disconnected")?;
            return Ok(());
        }
    }
    bail!("storage signing cancelled")
}

async fn receive(
    mut socket: tokio::net::unix::ReadHalf<'_>,
    mut pending: mpsc::Receiver<Vec<Reply>>,
    mut records: Option<(mpsc::Sender<MappingRecord>, watch::Sender<bool>)>,
) -> Result<()> {
    let mut wire = Vec::new();
    let mut replies = Vec::<Reply>::new().into_iter();
    loop {
        let length = socket
            .read_u32()
            .await
            .context("storage signer disconnected")? as usize;
        ensure!(
            length > 0 && length <= MAX_MESSAGE,
            "invalid signing reply size"
        );
        wire.resize(length, 0);
        socket
            .read_exact(&mut wire)
            .await
            .context("storage signer disconnected")?;
        match serde_json::from_slice(&wire)? {
            SigningReply::MappingFailed => {
                // Stop job admission and wake the planner ahead of
                // buffered entries. Workers can still sign cleanup.
                let (_sender, stop) = records
                    .take()
                    .context("unexpected storage mapping failure")?;
                stop.send_replace(true);
            }
            SigningReply::Mapping(batch) => {
                ensure!(
                    !batch.is_empty() && batch.len() <= 128,
                    "invalid storage mapping batch"
                );
                for record in batch {
                    let end = matches!(record, MappingRecord::End);
                    // Never block signing behind the plan. Only the
                    // reader can release credits for the next group.
                    let (sender, _) = records.as_ref().context("unexpected storage mapping")?;
                    // A cancelled plan may leave entries in flight.
                    if let Err(mpsc::error::TrySendError::Full(_)) = sender.try_send(record) {
                        bail!("storage mapping exceeded its window");
                    }
                    if end {
                        records.take();
                    }
                }
            }
            SigningReply::Finished
                if records.is_none()
                    && replies.len() == 0
                    && pending.try_recv().is_ok_and(|batch| batch.is_empty()) =>
            {
                return Ok(())
            }
            SigningReply::Signed(urls) => {
                // The sender queues the waiters before writing the
                // request. One batch can span several URL replies,
                // with mapping entries between them.
                if replies.len() == 0 {
                    replies = pending
                        .try_recv()
                        .context("unexpected storage signing response")?
                        .into_iter();
                }
                ensure!(
                    !urls.is_empty() && urls.len() <= replies.len(),
                    "invalid storage signing response length"
                );
                for url in urls {
                    // Consume even a cancelled request's reply. Giving it
                    // to the next caller could authorize the wrong key.
                    let _ = replies.next().unwrap().send(url);
                }
            }
            SigningReply::Error(error) => bail!("the machine that started this copy: {error}"),
            _ => bail!("invalid storage signing response"),
        }
    }
}
