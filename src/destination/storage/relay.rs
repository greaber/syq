//! A relay discovers requests while copying. Keep sending new batches on
//! the existing signing session while earlier replies are still in flight.
//! Each batch uses just one of the two grants. Replies arrive in order.
use super::{batches, write_message, SigningReply, SigningRequest, Unsigned, MAX_MESSAGE};
use anyhow::{bail, ensure, Context, Result};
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

#[derive(Clone)]
pub(crate) struct Relay {
    requests: mpsc::Sender<Option<Request>>,
    done: watch::Receiver<Option<Result<(), String>>>,
}

impl Relay {
    pub(crate) fn new(socket: std::os::unix::net::UnixStream) -> Result<Self> {
        socket.set_nonblocking(true)?;
        let mut socket = UnixStream::from_std(socket)?;
        let (requests, incoming) = mpsc::channel(128);
        let (end, done) = watch::channel(None);
        tokio::spawn(async move {
            let (read, write) = socket.split();
            // Limit both the number of unacknowledged batches and their
            // size. A blocked writer must never prevent reading a refusal.
            let (sent, pending) = mpsc::channel(128);
            let run = async {
                tokio::try_join!(receive(read, pending), send(write, incoming, sent))?;
                Ok::<_, anyhow::Error>(())
            };
            tokio::select! {
                _ = end.closed() => (),
                result = run => { end.send_replace(Some(result.map_err(|e| format!("{e:#}")))); }
            }
        });
        Ok(Self { requests, done })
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
        if self.requests.send(Some(request)).await.is_ok() {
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
        let _ = self.requests.send(None).await;
        self.result().await
    }
}

async fn send(
    mut socket: tokio::net::unix::WriteHalf<'_>,
    mut requests: mpsc::Receiver<Option<Request>>,
    sent: mpsc::Sender<Vec<Reply>>,
) -> Result<()> {
    let mut jobs = Vec::new();
    let mut wire = Vec::new();
    while requests.recv_many(&mut jobs, 128).await > 0 {
        // Send the first requests immediately. Once the reader already
        // has replies queued behind the current one, give simultaneous
        // callers up to a millisecond to fill a single signing message.
        if sent.capacity() < sent.max_capacity() {
            let until = tokio::time::Instant::now() + std::time::Duration::from_millis(1);
            while jobs.len() < 128 && jobs.last().is_some_and(Option::is_some) {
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
            let Some(request) = job else {
                finish = true;
                break;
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
) -> Result<()> {
    let mut wire = Vec::new();
    while let Some(batch) = pending.recv().await {
        // A single batch can need several replies when URLs are large.
        let mut replies = batch.into_iter();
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
                SigningReply::Finished if replies.len() == 0 => return Ok(()),
                SigningReply::Signed(urls) => {
                    ensure!(
                        !urls.is_empty() && urls.len() <= replies.len(),
                        "invalid storage signing response length"
                    );
                    for url in urls {
                        // Consume even a cancelled request's reply. Giving it
                        // to the next caller could authorize the wrong key.
                        let _ = replies.next().unwrap().send(url);
                    }
                    if replies.len() == 0 {
                        break;
                    }
                }
                SigningReply::Error(error) => bail!("the machine that started this copy: {error}"),
                _ => bail!("invalid storage signing response"),
            }
        }
    }
    bail!("storage signing stopped before acknowledgement")
}
