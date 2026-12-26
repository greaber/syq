//! A second, full-duplex socket carries complete short callbacks. Keep the
//! control socket free for new descriptors, including a producer that grows
//! beyond the inline limit while other callbacks are waiting for it.
use super::channel::{Channel, Message};
use crate::descriptor_copy::batch::BYTES;
use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use std::{
    collections::HashMap,
    os::{fd::AsRawFd, unix::net::UnixStream},
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    sync::{mpsc, oneshot},
};

// A request without data asks the client to produce bytes. The same code
// in a reply asks for a conventional start (without restarting the callback).
const STREAM: u32 = u32::MAX;
const REFUSE: u32 = STREAM - 1;
const _: () = assert!(BYTES == 16384);
type Reply = oneshot::Sender<Result<Option<Bytes>>>;
struct Request {
    entry: u64,
    data: Option<Bytes>,
    reply: Reply,
}
pub(super) struct Batch(mpsc::Sender<Request>);

impl Batch {
    pub(super) fn connect(channel: &Channel) -> Result<Self> {
        let (socket, peer) = crate::process::with_inheritance_guard(UnixStream::pair)?;
        socket.set_nonblocking(true)?;
        let socket = tokio::net::UnixStream::from_std(socket)?;
        channel.send(Message::Batch, &[peer.as_raw_fd()])?;
        // Each live callback holds one slot until the reply. A failed
        // connection drops all outstanding senders and prevents new work.
        let (tx, rx) = mpsc::channel(256);
        tokio::spawn(async move {
            let _ = exchange(socket, rx).await;
        });
        Ok(Self(tx))
    }
}

async fn exchange(
    mut socket: tokio::net::UnixStream,
    mut requests: mpsc::Receiver<Request>,
) -> Result<()> {
    let (read, mut write) = socket.split();
    let pending = Mutex::new(HashMap::new());
    let send = async {
        let mut batch = Vec::new();
        let mut bytes = Vec::new();
        while requests.recv_many(&mut batch, 16).await > 0 {
            bytes.clear();
            for Request { entry, data, reply } in batch.drain(..) {
                let size = data.as_ref().map_or(STREAM, |data| data.len() as u32);
                pending
                    .lock()
                    .unwrap()
                    .insert(entry, (data.is_none(), reply));
                bytes.extend_from_slice(&entry.to_be_bytes());
                bytes.extend_from_slice(&size.to_be_bytes());
                if let Some(data) = data {
                    bytes.extend_from_slice(&data);
                }
            }
            write.write_all(&bytes).await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let receive = async {
        let mut read = BufReader::with_capacity(64 * 1024, read);
        loop {
            let entry = read.read_u64().await?;
            let size = read.read_u32().await?;
            // Leave this entry in the map until the whole frame is valid.
            // A short read must fail this callback as well as its siblings.
            let produce = pending
                .lock()
                .unwrap()
                .get(&entry)
                .context("unexpected callback batch reply")?
                .0;
            let data = match size {
                STREAM => Ok(None),
                REFUSE => Err(anyhow::anyhow!("callback did not commit")),
                _ => {
                    ensure!(
                        size as usize <= BYTES && (produce || size == 0),
                        "invalid callback batch length"
                    );
                    let mut data = vec![0; size as usize];
                    read.read_exact(&mut data)
                        .await
                        .context("incomplete callback batch payload")?;
                    Ok(Some(Bytes::from(data)))
                }
            };
            let (_, reply) = pending.lock().unwrap().remove(&entry).unwrap();
            let _ = reply.send(data);
        }
    };
    // Never hold the write side up waiting for a particular response, or
    // require the client to finish reading while its own writes are blocked.
    let result = tokio::select! {
        result = send => result,
        result = receive => result,
    };
    if let Err(error) = &result {
        for (_, reply) in pending.into_inner().unwrap().into_values() {
            let _ = reply.send(Err(anyhow::anyhow!("callback batch failed: {error:#}")));
        }
    }
    result
}

impl Batch {
    pub(super) async fn request(
        &self,
        entry: u64,
        data: Option<Bytes>,
        cancelled: &AtomicBool,
    ) -> Result<Option<Bytes>> {
        let (reply, mut response) = oneshot::channel();
        self.0
            .send(Request { entry, data, reply })
            .await
            .map_err(|_| anyhow::anyhow!("callback batch connection lost"))?;
        loop {
            match tokio::time::timeout(Duration::from_millis(100), &mut response).await {
                Ok(result) => {
                    return result.context("callback batch connection lost")?;
                }
                Err(_) => ensure!(!cancelled.load(Relaxed), "stream cancelled"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
    };

    async fn submit(
        batch: &Batch,
        entry: u64,
        data: Option<Bytes>,
    ) -> oneshot::Receiver<Result<Option<Bytes>>> {
        let (reply, result) = oneshot::channel();
        batch.0.send(Request { entry, data, reply }).await.unwrap();
        result
    }

    async fn reply(socket: &mut UnixStream, entry: u64, size: u32) {
        socket.write_u64(entry).await.unwrap();
        socket.write_u32(size).await.unwrap();
    }

    #[tokio::test]
    async fn mixed_batch_replies_can_arrive_in_any_order() {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        let (send, receive) = mpsc::channel(16);
        let batch = Batch(send);
        let reader = tokio::spawn(exchange(socket, receive));
        let upload = submit(&batch, 8, None).await;
        let download = submit(&batch, 27, Some(Bytes::from_static(b"abc"))).await;
        let reject = submit(&batch, 10, None).await;
        let promote = submit(&batch, 18, None).await;
        for (index, size) in [(8, STREAM), (27, 3), (10, STREAM), (18, STREAM)] {
            assert_eq!(peer.read_u64().await.unwrap(), index);
            assert_eq!(peer.read_u32().await.unwrap(), size);
            if size == 3 {
                let mut data = [0; 3];
                peer.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"abc");
            }
        }
        reply(&mut peer, 18, STREAM).await;
        reply(&mut peer, 27, 0).await;
        reply(&mut peer, 10, REFUSE).await;
        reply(&mut peer, 8, 2).await;
        peer.write_all(b"xy").await.unwrap();
        assert_eq!(upload.await.unwrap().unwrap().unwrap(), b"xy"[..]);
        assert!(download.await.unwrap().unwrap().unwrap().is_empty());
        assert!(reject.await.unwrap().is_err());
        assert!(promote.await.unwrap().unwrap().is_none());
        drop(batch);
        reader.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn broken_batch_never_commits_a_partial_or_unrelated_reply() {
        for (entry, size) in [(1, 2), (1, 16385), (2, 1), (3, 0)] {
            let (socket, mut peer) = UnixStream::pair().unwrap();
            let (send, receive) = mpsc::channel(16);
            let batch = Batch(send);
            let reader = tokio::spawn(exchange(socket, receive));
            let upload = submit(&batch, 1, None).await;
            let download = submit(&batch, 2, Some(Bytes::new())).await;
            peer.read_exact(&mut [0; 24]).await.unwrap();
            reply(&mut peer, entry, size).await;
            if size == 2 {
                peer.write_all(b"z").await.unwrap();
                peer.shutdown().await.unwrap();
            }
            assert!(reader.await.unwrap().is_err());
            assert!(upload.await.unwrap().is_err());
            assert!(download.await.unwrap().is_err());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_releases_a_callback_waiting_for_its_reply() {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        let (send, receive) = mpsc::channel(16);
        let batch = Batch(send);
        let reader = tokio::spawn(exchange(socket, receive));
        let cancelled = AtomicBool::new(false);
        let request = batch.request(3, None, &cancelled);
        let stop = async {
            peer.read_exact(&mut [0; 12]).await.unwrap();
            cancelled.store(true, Relaxed);
            tokio::time::advance(Duration::from_millis(100)).await;
        };
        let (result, ()) = tokio::join!(request, stop);
        assert!(result.unwrap_err().to_string().contains("cancelled"));
        drop(batch);
        reader.await.unwrap().unwrap();
    }
}
