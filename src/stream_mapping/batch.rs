//! A second, full-duplex socket carries complete short callbacks. Keep the
//! control socket free for new descriptors, including a producer that grows
//! beyond the inline limit while other callbacks are waiting for it.
use super::channel::{Channel, Message, BATCH_RECEIPT};
use crate::descriptor_copy::batch::BYTES;
use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use std::{
    collections::HashMap,
    os::{fd::AsRawFd, unix::net::UnixStream},
    sync::Mutex,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    sync::{mpsc, oneshot, watch, OnceCell},
};

// A request without data asks the client to produce bytes. The same code
// in a reply asks for a conventional start (without restarting the callback).
const STREAM: u32 = u32::MAX;
const REFUSE: u32 = STREAM - 1;
const GROUP: usize = 16;
const _: () = assert!(BYTES == 16384);
type Reply = oneshot::Sender<Result<Option<Bytes>>>;
struct Request {
    entry: u64,
    data: Option<Bytes>,
    reply: Reply,
}
// If a whole group asked for descriptors, trying every entry twice is
// expensive. Sample one per group, then once per group of groups if even
// the probes all need pipes. Keep producers and consumers separate.
#[derive(Default)]
struct Offers {
    switched: usize,
    skip: usize,
}
impl Offers {
    fn offer(&mut self) -> bool {
        if self.skip != 0 {
            self.skip -= 1;
            return false;
        }
        // Don't open a wave of probes before the first reply arrives.
        if self.switched >= GROUP {
            self.skip = if self.switched >= 2 * GROUP {
                GROUP * GROUP - 1
            } else {
                GROUP - 1
            };
        }
        true
    }

    fn replied(&mut self, switched: bool) {
        if !switched {
            *self = Self::default();
        } else {
            self.switched += 1;
            if self.switched == GROUP {
                self.skip = GROUP - 1;
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Batch {
    sender: OnceCell<mpsc::Sender<Request>>,
    producers: Mutex<Offers>,
    consumers: Mutex<Offers>,
}

impl Batch {
    fn connect(&self, channel: &Channel) -> Result<mpsc::Sender<Request>> {
        let (socket, peer) = crate::process::with_inheritance_guard(UnixStream::pair)?;
        socket.set_nonblocking(true)?;
        let socket = tokio::net::UnixStream::from_std(socket)?;
        // On macOS an in-flight Unix socket can lose its receive queue if
        // SCM_RIGHTS holds its only reference. Keep this end open until the
        // client confirms receipt on the pipe delivered alongside it.
        let receipt = if BATCH_RECEIPT {
            let (writer, reader) =
                crate::process::with_inheritance_guard(tokio::net::unix::pipe::pipe)?;
            channel.send(Message::Batch, &[peer.as_raw_fd(), writer.as_raw_fd()])?;
            Some((peer, reader))
        } else {
            channel.send(Message::Batch, &[peer.as_raw_fd()])?;
            None
        };
        // Each live callback holds one slot until the reply. A failed
        // connection drops all outstanding senders and prevents new work.
        let (tx, rx) = mpsc::channel(256);
        let stop = channel.cancelled.subscribe();
        tokio::spawn(async move {
            let _ = exchange(socket, rx, stop, receipt).await;
        });
        Ok(tx)
    }

    fn offers(&self, produce: bool) -> &Mutex<Offers> {
        if produce {
            &self.producers
        } else {
            &self.consumers
        }
    }

    pub(super) fn offer(&self, produce: bool) -> bool {
        self.offers(produce).lock().unwrap().offer()
    }

    pub(super) async fn request(
        &self,
        channel: &Channel,
        entry: u64,
        data: Option<Bytes>,
    ) -> Result<Option<Bytes>> {
        let produce = data.is_none();
        let tx = self
            .sender
            .get_or_try_init(|| async { self.connect(channel) })
            .await?;
        let (reply, response) = oneshot::channel();
        tx.send(Request { entry, data, reply })
            .await
            .map_err(|_| anyhow::anyhow!("callback batch connection lost"))?;
        let result = response.await.context("callback batch connection lost")??;
        self.offers(produce)
            .lock()
            .unwrap()
            .replied(result.is_none());
        Ok(result)
    }
}

async fn exchange(
    mut socket: tokio::net::UnixStream,
    mut requests: mpsc::Receiver<Request>,
    mut stop: watch::Receiver<bool>,
    receipt: Option<(UnixStream, tokio::net::unix::pipe::Receiver)>,
) -> Result<()> {
    let (read, mut write) = socket.split();
    let pending = Mutex::new(HashMap::new());
    let send = async {
        let mut batch = Vec::new();
        let mut bytes = Vec::new();
        while requests.recv_many(&mut batch, GROUP).await > 0 {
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
        if let Some((peer, mut reader)) = receipt {
            // Sending can proceed immediately. Drop our copy before reading
            // replies so a client disconnect still ends the exchange.
            // A fork can keep another writer open, so don't wait for EOF.
            ensure!(
                reader.read_u8().await? == b'R',
                "invalid callback batch receipt"
            );
            drop(peer);
        }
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
        _ = stop.wait_for(|cancelled| *cancelled) => Err(anyhow::anyhow!("stream cancelled")),
    };
    if let Err(error) = &result {
        for (_, reply) in pending.into_inner().unwrap().into_values() {
            let _ = reply.send(Err(anyhow::anyhow!("callback batch failed: {error:#}")));
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
    };

    async fn submit(
        batch: &mpsc::Sender<Request>,
        entry: u64,
        data: Option<Bytes>,
    ) -> oneshot::Receiver<Result<Option<Bytes>>> {
        let (reply, result) = oneshot::channel();
        batch.send(Request { entry, data, reply }).await.unwrap();
        result
    }

    async fn reply(socket: &mut UnixStream, entry: u64, size: u32) {
        socket.write_u64(entry).await.unwrap();
        socket.write_u32(size).await.unwrap();
    }

    #[tokio::test]
    async fn an_in_flight_socket_stays_open_until_receipt_or_cancellation() {
        use std::io::{ErrorKind, Read};
        for cancel in [false, true] {
            let (socket, peer) = std::os::unix::net::UnixStream::pair().unwrap();
            socket.set_nonblocking(true).unwrap();
            let mut probe = socket.try_clone().unwrap();
            let socket = UnixStream::from_std(socket).unwrap();
            let (mut writer, reader) = tokio::net::unix::pipe::pipe().unwrap();
            let (tx, receive) = mpsc::channel(GROUP);
            let (stop, stopped) = watch::channel(false);
            let reply = submit(&tx, 3, None).await;
            let mut task = std::pin::pin!(exchange(socket, receive, stopped, Some((peer, reader))));
            // The client has yet to collect its descriptors. Only the
            // pending receipt keeps the other end open here.
            assert!(futures_util::poll!(&mut task).is_pending());
            assert_eq!(
                probe.read(&mut [0]).unwrap_err().kind(),
                ErrorKind::WouldBlock
            );
            if cancel {
                stop.send_replace(true);
            } else {
                // Receipt without a surviving client must expose the disconnect.
                writer.write_all(b"R").await.unwrap();
            }
            assert_eq!(
                task.await.unwrap_err().to_string().contains("cancelled"),
                cancel
            );
            assert!(reply.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn requests_can_arrive_immediately_but_replies_need_a_valid_receipt() {
        for receipt in [b"R".as_slice(), b"X", b""] {
            let (socket, peer) = UnixStream::pair().unwrap();
            let peer = peer.into_std().unwrap();
            let mut client = UnixStream::from_std(peer.try_clone().unwrap()).unwrap();
            let (mut writer, reader) = tokio::net::unix::pipe::pipe().unwrap();
            let (batch, receive) = mpsc::channel(GROUP);
            let (_cancel, stopped) = watch::channel(false);
            let task = tokio::spawn(exchange(socket, receive, stopped, Some((peer, reader))));
            let response = submit(&batch, 7, None).await;
            assert_eq!(client.read_u64().await.unwrap(), 7);
            assert_eq!(client.read_u32().await.unwrap(), STREAM);
            reply(&mut client, 7, 1).await;
            client.write_all(b"x").await.unwrap();
            if receipt.is_empty() {
                drop(writer);
            } else {
                writer.write_all(receipt).await.unwrap();
            }
            if receipt == b"R" {
                // A child could hold another writer open until the copy ends.
                assert_eq!(response.await.unwrap().unwrap().unwrap(), b"x"[..]);
                drop(batch);
                task.await.unwrap().unwrap();
            } else {
                assert!(response.await.unwrap().is_err());
                assert!(task.await.unwrap().is_err());
            }
        }
    }

    #[tokio::test]
    async fn mixed_batch_replies_can_arrive_in_any_order() {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        let (batch, receive) = mpsc::channel(GROUP);
        let (_cancel, stopped) = watch::channel(false);
        let reader = tokio::spawn(exchange(socket, receive, stopped, None));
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
            let (batch, receive) = mpsc::channel(GROUP);
            let (_cancel, stopped) = watch::channel(false);
            let reader = tokio::spawn(exchange(socket, receive, stopped, None));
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

    #[tokio::test]
    async fn cancellation_releases_a_callback_waiting_for_its_reply() {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        let (tx, receive) = mpsc::channel(GROUP);
        let (cancel, stopped) = watch::channel(false);
        let reader = tokio::spawn(exchange(socket, receive, stopped, None));
        let request = submit(&tx, 3, None).await;
        peer.read_exact(&mut [0; 12]).await.unwrap();
        cancel.send_replace(true);
        assert!(request
            .await
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("cancelled"));
        assert!(reader.await.unwrap().is_err());
    }

    #[test]
    fn repeated_switches_skip_offers_only_until_small_callbacks_return() {
        let batch = Batch::default();
        for _ in 0..GROUP {
            assert!(batch.offer(true));
            batch.producers.lock().unwrap().replied(true);
        }
        for _ in 1..GROUP {
            assert!(!batch.offer(true));
            assert!(batch.offer(false));
        }
        assert!(batch.offer(true));
        assert!(!batch.offer(true));
        batch.producers.lock().unwrap().replied(false);
        for _ in 0..GROUP {
            assert!(batch.offer(true));
        }
    }

    #[test]
    fn a_long_run_of_pipe_uploads_needs_only_occasional_probes() {
        let mut offers = Offers::default();
        let mut switches = 0;
        for _ in 0..4096 {
            if offers.offer() {
                switches += 1;
                offers.replied(true);
            }
        }
        assert!(switches < 64);
        assert!((0..GROUP * GROUP).any(|_| offers.offer()));
        offers.replied(false);
        assert!(offers.offer());
    }
}
