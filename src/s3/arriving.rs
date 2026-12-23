//! Contents that are passed on while they still arrive.
//!
//! A part of an object that is copied between two services is written to one
//! as it is read from the other. All of it stays in memory until then, so that
//! it can be sent again, and is read at the source's speed, whatever that of the
//! destination.
//!
//! It is kept in pieces that are used again and again. One block for all of a
//! part would take its memory before anything has arrived, from the heap of
//! the thread that happens to ask for it, which keeps it afterwards.
use super::{client, retry::Permanent};
use aws_sdk_s3::primitives::ByteStream;
use aws_smithy_types::body::SdkBody;
use bytes::Bytes;
use std::{
    future::poll_fn,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc, Mutex,
    },
    task::{Context, Poll, Waker},
};

/// How much arrives before it is passed on, unless it is the end. A connection
/// brings far less at a time, and each piece wakes those who wait for it. Even
/// a slow one brings this much in a few milliseconds.
const PIECE: usize = 256 << 10;

/// The memory of pieces that nothing needs any more, and how many are in use.
/// There are never more of the former, so a copy that has come to its small
/// objects does not keep what its large ones took.
static POOL: Mutex<Pool> = Mutex::new(Pool {
    free: Vec::new(),
    used: 0,
});
struct Pool {
    free: Vec<Vec<u8>>,
    used: usize,
}
fn pool() -> std::sync::MutexGuard<'static, Pool> {
    // It holds no invariant a panic could break.
    POOL.lock().unwrap_or_else(|e| e.into_inner())
}

struct Piece(Vec<u8>);
impl Piece {
    /// Room for the next of `missing` bytes.
    fn new(missing: u64) -> Self {
        if missing < PIECE as u64 {
            return Self(Vec::with_capacity(missing as usize));
        }
        let memory = {
            let mut pool = pool();
            pool.used += 1;
            pool.free.pop()
        };
        Self(memory.unwrap_or_else(|| Vec::with_capacity(PIECE)))
    }
}
impl AsRef<[u8]> for Piece {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
impl Drop for Piece {
    fn drop(&mut self) {
        let mut memory = std::mem::take(&mut self.0);
        if memory.capacity() >= PIECE {
            memory.clear();
            let mut pool = pool();
            pool.used -= 1;
            pool.free.push(memory);
            let keep = pool.used.min(pool.free.len());
            let surplus = pool.free.split_off(keep);
            drop(pool);
            drop(surplus);
        }
    }
}

/// The contents so far. Clones share them.
#[derive(Clone)]
pub(super) struct Arriving(Arc<Shared>);
struct Shared {
    length: u64,
    state: Mutex<State>,
}
#[derive(Default)]
struct State {
    pieces: Vec<Bytes>,
    end: Option<End>,
    waiting: Vec<Waker>,
}
#[derive(Clone, Copy, PartialEq)]
enum End {
    Complete,
    /// There will be no more, and what was there may be gone.
    Broken,
}

/// Takes the contents in.
pub(super) struct Intake {
    length: u64,
    to: Arriving,
}

/// `length` bytes that are yet to arrive.
pub(super) fn arriving(length: u64) -> (Intake, Arriving) {
    let contents = Arriving(Arc::new(Shared {
        length,
        state: Mutex::default(),
    }));
    let intake = Intake {
        length,
        to: contents.clone(),
    };
    (intake, contents)
}

impl Intake {
    /// Take in all of `body`. The last piece is passed on once the body has
    /// ended: only then is it certain that the source has not sent more, and
    /// that a checksum it may have announced is that of the contents. If the
    /// body fails, the contents are broken, for whoever has begun to use them.
    pub async fn fill(self, mut body: ByteStream) -> anyhow::Result<()> {
        let mut missing = self.length;
        let mut piece = None::<Piece>;
        while let Some(bytes) = client::body_read(body.try_next()).await?? {
            let mut bytes = &*bytes;
            anyhow::ensure!(
                bytes.len() as u64 <= missing,
                "S3 GET returned more than the bytes it announced"
            );
            while !bytes.is_empty() {
                if piece.as_ref().is_some_and(|piece| piece.0.len() == PIECE) {
                    self.to.go_on(piece.take(), None);
                }
                let piece = piece.get_or_insert_with(|| Piece::new(missing));
                let (now, rest) = bytes.split_at(bytes.len().min(PIECE - piece.0.len()));
                piece.0.extend_from_slice(now);
                missing -= now.len() as u64;
                bytes = rest;
            }
        }
        anyhow::ensure!(missing == 0, "S3 GET ended {missing} bytes early");
        self.to.go_on(piece, Some(End::Complete));
        Ok(())
    }
}
impl Drop for Intake {
    fn drop(&mut self) {
        let complete = self.to.state().end.is_some();
        if !complete {
            self.to.go_on(None, Some(End::Broken));
        }
    }
}

impl Arriving {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        // The state holds no invariant a panic could break.
        self.0.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn go_on(&self, piece: Option<Piece>, end: Option<End>) {
        let mut state = self.state();
        state.pieces.extend(piece.map(Bytes::from_owner));
        state.end = end;
        let waiting = std::mem::take(&mut state.waiting);
        drop(state);
        waiting.into_iter().for_each(Waker::wake);
    }
    /// Give the memory back, whoever still holds the contents. The HTTP client
    /// can keep the body of a request that was given up for as long as the
    /// service leaves the connection open and reads nothing.
    pub fn clear(&self) {
        let pieces = std::mem::take(&mut self.state().pieces);
        drop(pieces);
        self.go_on(None, Some(End::Broken));
    }
    /// Piece `number`, or how the contents ended before it.
    fn poll_piece(&self, number: usize, cx: &mut Context<'_>) -> Poll<Result<Bytes, End>> {
        let mut state = self.state();
        if let Some(piece) = state.pieces.get(number) {
            return Poll::Ready(Ok(piece.clone()));
        }
        if let Some(end) = state.end {
            return Poll::Ready(Err(end));
        }
        if !state.waiting.iter().any(|w| w.will_wake(cx.waker())) {
            state.waiting.push(cx.waker().clone());
        }
        Poll::Pending
    }
    /// All pieces, once they are there. `None` if they will not all be.
    pub async fn complete(&self) -> Option<Vec<Bytes>> {
        // There are never more pieces than bytes.
        let after_all = self.0.length as usize;
        let end = poll_fn(|cx| self.poll_piece(after_all, cx)).await.err();
        (end == Some(End::Complete)).then(|| self.state().pieces.clone())
    }
    /// A body that sends the contents from the first byte on, as they arrive. If
    /// they will not all arrive, it fails for good, which ends its request.
    pub fn body(&self) -> (SdkBody, Sent) {
        let sent = Sent(Arc::new((self.0.length == 0).into()));
        let body = Sending {
            contents: self.clone(),
            next: 0,
            left: self.0.length,
            sent: sent.clone(),
        };
        (SdkBody::from_body_1_x(body), sent)
    }
}

/// Whether one body has been sent to its end. That of an earlier attempt can
/// still be under way when the next one has begun, and says nothing about it.
#[derive(Clone, Default)]
pub(super) struct Sent(Arc<AtomicBool>);
impl Sent {
    pub fn all(&self) -> bool {
        self.0.load(Relaxed)
    }
}

struct Sending {
    contents: Arriving,
    next: usize,
    left: u64,
    sent: Sent,
}
impl http_body::Body for Sending {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        if self.left == 0 {
            return Poll::Ready(None);
        }
        let piece = std::task::ready!(self.contents.poll_piece(self.next, cx));
        Poll::Ready(Some(match piece {
            Ok(piece) => {
                self.next += 1;
                self.left -= piece.len() as u64;
                if self.left == 0 {
                    self.sent.0.store(true, Relaxed);
                }
                Ok(http_body::Frame::data(piece))
            }
            Err(_) => Err(std::io::Error::other(Permanent::new(
                "the source did not send all of it",
            ))),
        }))
    }
    fn is_end_stream(&self) -> bool {
        self.left == 0
    }
    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.left)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    const LENGTH: usize = 5 * PIECE / 2;
    fn contents() -> Vec<u8> {
        (0..LENGTH).map(|i| (i % 251) as u8).collect()
    }
    /// A body that sends what comes through the channel, until that fails or
    /// ends.
    type Sender = tokio::sync::mpsc::UnboundedSender<Result<Bytes, &'static str>>;
    fn channel() -> (Sender, ByteStream) {
        struct Channel(tokio::sync::mpsc::UnboundedReceiver<Result<Bytes, &'static str>>);
        impl http_body::Body for Channel {
            type Data = Bytes;
            type Error = std::io::Error;
            fn poll_frame(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
                self.0.poll_recv(cx).map(|next| {
                    next.map(|next| {
                        next.map(http_body::Frame::data)
                            .map_err(std::io::Error::other)
                    })
                })
            }
        }
        let (send, receive) = tokio::sync::mpsc::unbounded_channel();
        let body = SdkBody::from_body_1_x(Channel(receive));
        (send, ByteStream::new(body))
    }
    /// The next frame, if it is there: its bytes, or that the body ended or
    /// failed.
    fn frame(body: &mut SdkBody) -> Option<Option<Result<Bytes, String>>> {
        let next = poll_fn(|cx| http_body::Body::poll_frame(Pin::new(&mut *body), cx));
        let frame = next.now_or_never()?;
        Some(frame.map(|frame| {
            let data = frame.map_err(|error| error.to_string())?;
            Ok(data.into_data().unwrap())
        }))
    }
    async fn settle() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn contents_are_sent_as_they_arrive_and_again_from_the_start() {
        let all = contents();
        let (intake, contents) = arriving(LENGTH as u64);
        let (source, body) = channel();
        let filled = tokio::spawn(intake.fill(body));
        let arrives = |range: std::ops::Range<usize>| {
            source
                .send(Ok(Bytes::copy_from_slice(&all[range])))
                .unwrap();
            settle()
        };
        let (mut first, first_sent) = contents.body();
        assert_eq!(first.content_length(), Some(LENGTH as u64));
        // Less than a piece waits for more, and a full one for what follows.
        arrives(0..PIECE).await;
        assert!(frame(&mut first).is_none());
        arrives(PIECE..PIECE + 7).await;
        assert_eq!(frame(&mut first).unwrap().unwrap().unwrap(), all[..PIECE]);
        assert!(frame(&mut first).is_none());

        // A second attempt begins while the rest still arrives. It gets the last
        // piece only when nothing follows.
        let (mut body, sent) = contents.body();
        arrives(PIECE + 7..LENGTH).await;
        let mut received = Vec::new();
        while let Some(piece) = frame(&mut body) {
            received.extend_from_slice(&piece.unwrap().unwrap());
        }
        assert!(received == all[..2 * PIECE] && !sent.all());
        drop(source);
        filled.await.unwrap().unwrap();
        // The first attempt comes to its end after all, which is not that of the
        // second.
        while frame(&mut first).unwrap().is_some() {}
        assert!(first_sent.all() && !sent.all());
        received.extend_from_slice(&frame(&mut body).unwrap().unwrap().unwrap());
        assert!(received == all && sent.all());
        assert!(frame(&mut body).unwrap().is_none());
        assert!(contents.complete().await.unwrap().concat() == all);
    }

    /// In the middle, after the last byte as with a wrong checksum, with too
    /// little, and with too much.
    #[tokio::test]
    async fn contents_that_break_off_are_never_sent_to_their_end() {
        let all = contents();
        for (arrives, error, reason) in [
            (LENGTH / 2, Some("reset"), "reset"),
            (LENGTH, Some("checksum"), "checksum"),
            (LENGTH - 1, None, "ended 1 bytes early"),
            (LENGTH + 1, None, "more than"),
        ] {
            let (intake, contents) = arriving(LENGTH as u64);
            let (source, body) = channel();
            let bytes = [&all[..], b"!"].concat();
            for bytes in bytes[..arrives].chunks(100_000) {
                source.send(Ok(Bytes::copy_from_slice(bytes))).unwrap();
            }
            if let Some(error) = error {
                source.send(Err(error)).unwrap();
            }
            drop(source);
            let (mut body_sent, sent) = contents.body();
            let failed = format!("{:#}", intake.fill(body).await.unwrap_err());
            assert!(failed.contains(reason), "{failed}");
            let mut pieces = 0;
            let ended = loop {
                match frame(&mut body_sent).expect("nothing more to wait for") {
                    Some(Ok(_)) => pieces += 1,
                    ended => break ended,
                }
            };
            assert_eq!(pieces, arrives.div_ceil(PIECE) - 1, "{reason}");
            let ended = ended.unwrap().unwrap_err();
            assert!(ended.contains("did not send all of it"), "{ended}");
            assert!(!sent.all());
            assert!(contents.complete().await.is_none());
        }
    }

    /// The HTTP client may keep the body of a request that was given up.
    #[tokio::test]
    async fn cleared_contents_are_gone_whoever_holds_them() {
        let (intake, contents) = arriving(LENGTH as u64);
        let (mut body, _) = contents.body();
        intake.fill(self::contents().into()).await.unwrap();
        assert!(frame(&mut body).unwrap().unwrap().is_ok());
        let piece = Arc::downgrade(&contents.0);
        contents.clear();
        assert!(contents.state().pieces.is_empty());
        drop(contents);
        assert!(piece.upgrade().is_some(), "the body still has them");
        assert!(frame(&mut body).unwrap().unwrap().is_err());
    }

    #[tokio::test]
    async fn pieces_are_used_again_and_nothing_is_complete_at_once() {
        let mut seen = std::collections::BTreeSet::new();
        let (mut again, mut last) = (0, None);
        for _ in 0..20 {
            let (intake, contents) = arriving(LENGTH as u64);
            intake.fill(vec![7; LENGTH].into()).await.unwrap();
            let pieces = contents.complete().await.unwrap();
            let used: Vec<_> = pieces.iter().map(|piece| piece.as_ptr() as usize).collect();
            assert_eq!(used.len(), 3);
            again += used.iter().filter(|piece| seen.contains(*piece)).count();
            seen.extend(used);
            // The one before is free now, while this one is in use.
            last = Some(contents);
        }
        // Tests in the same process can use the same pieces.
        assert!(again >= 18, "{again}");
        drop(last);
        let bounded = {
            let pool = pool();
            pool.free.len() <= pool.used
        };
        assert!(bounded, "more are free than in use");
        let (intake, empty) = arriving(0);
        let (mut body, sent) = empty.body();
        assert!(frame(&mut body).unwrap().is_none() && sent.all());
        intake.fill(ByteStream::from_static(b"")).await.unwrap();
        assert!(empty.complete().await.unwrap().is_empty());
    }
}
