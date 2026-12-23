//! Contents that are passed on while they still arrive.
//!
//! A part of an object that is copied between two services is written to one
//! as it is read from the other. All of it stays in memory until then, so that
//! it can be sent again, hashed in its turn, and read at the source's speed,
//! whatever that of the destination.
//!
//! It is kept in pieces that are used again and again. One block for all of a
//! part would take its memory before anything has arrived, from the heap of
//! the thread that happens to ask for it, which keeps it afterwards.
use super::{client, retry::Permanent};
use aws_sdk_s3::primitives::ByteStream;
use aws_smithy_types::body::SdkBody;
use bytes::Bytes;
use std::{
    any::Any,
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

/// The memory of pieces that nothing needs any more. All of them were in use at
/// once, within the budget for the contents.
static FREE: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
fn free() -> std::sync::MutexGuard<'static, Vec<Vec<u8>>> {
    // It holds no invariant a panic could break.
    FREE.lock().unwrap_or_else(|e| e.into_inner())
}

struct Piece(Vec<u8>);
impl Piece {
    /// Room for the next of `missing` bytes.
    fn new(missing: u64) -> Self {
        if missing < PIECE as u64 {
            return Self(Vec::with_capacity(missing as usize));
        }
        let used = free().pop();
        Self(used.unwrap_or_else(|| Vec::with_capacity(PIECE)))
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
            free().push(memory);
        }
    }
}

/// The contents so far. Clones share them, and the room they take in memory.
#[derive(Clone)]
pub(super) struct Arriving(Arc<Shared>);
struct Shared {
    length: u64,
    state: Mutex<State>,
    _room: Box<dyn Any + Send + Sync>,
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
    /// The rest will not arrive.
    Broken,
}

/// Takes the contents in. If it is dropped before they are complete, they stay
/// incomplete.
pub(super) struct Intake {
    /// The piece that is being filled.
    piece: Option<Piece>,
    missing: u64,
    to: Arriving,
}

/// `length` bytes that are yet to arrive. `room` is what they take of a budget.
pub(super) fn arriving(length: u64, room: impl Any + Send + Sync) -> (Intake, Arriving) {
    let contents = Arriving(Arc::new(Shared {
        length,
        state: Mutex::new(State {
            end: (length == 0).then_some(End::Complete),
            ..State::default()
        }),
        _room: Box::new(room),
    }));
    let intake = Intake {
        piece: None,
        missing: length,
        to: contents.clone(),
    };
    (intake, contents)
}

impl Intake {
    /// How many bytes at the end have not arrived.
    pub fn missing(&self) -> u64 {
        self.missing
    }
    /// Take in the rest from `body`. What has arrived before it fails stays.
    pub async fn fill(&mut self, mut body: ByteStream) -> anyhow::Result<()> {
        while let Some(bytes) = client::body_read(body.try_next()).await?? {
            anyhow::ensure!(
                bytes.len() as u64 <= self.missing,
                "S3 GET returned more than the bytes it announced"
            );
            self.take(&bytes);
        }
        anyhow::ensure!(
            self.missing == 0,
            "S3 GET ended {} bytes early",
            self.missing
        );
        Ok(())
    }
    fn take(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let missing = self.missing;
            let piece = self.piece.get_or_insert_with(|| Piece::new(missing));
            let (now, rest) = bytes.split_at(bytes.len().min(PIECE - piece.0.len()));
            piece.0.extend_from_slice(now);
            self.missing -= now.len() as u64;
            bytes = rest;
            if piece.0.len() == PIECE || self.missing == 0 {
                let full = self.piece.take().map(Bytes::from_owner);
                let end = (self.missing == 0).then_some(End::Complete);
                self.to.go_on(full, end);
            }
        }
    }
}
impl Drop for Intake {
    fn drop(&mut self) {
        if self.missing > 0 {
            self.to.go_on(None, Some(End::Broken));
        }
    }
}

impl Arriving {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        // The state holds no invariant a panic could break.
        self.0.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn go_on(&self, piece: Option<Bytes>, end: Option<End>) {
        let mut state = self.state();
        state.pieces.extend(piece);
        state.end = end;
        let waiting = std::mem::take(&mut state.waiting);
        drop(state);
        waiting.into_iter().for_each(Waker::wake);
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
    /// Pass each piece to `each` once it is there. Returns whether all of them
    /// were.
    pub async fn each(&self, mut each: impl FnMut(&[u8])) -> bool {
        for number in 0.. {
            match poll_fn(|cx| self.poll_piece(number, cx)).await {
                Ok(piece) => each(&piece),
                Err(end) => return end == End::Complete,
            }
            // Many can be there already.
            tokio::task::yield_now().await;
        }
        unreachable!("the pieces come to an end")
    }
    /// All pieces, once they are there. `None` if they will not all be.
    pub async fn complete(&self) -> Option<Vec<Bytes>> {
        // There are never more pieces than bytes.
        let after_all = self.0.length as usize;
        let end = poll_fn(|cx| self.poll_piece(after_all, cx)).await.err();
        (end == Some(End::Complete)).then(|| self.state().pieces.clone())
    }
    /// A body that sends the contents from the first byte on, as they arrive,
    /// and sets `sent` with the last. If they will not all arrive, it fails for
    /// good, which ends its request.
    pub fn body(&self, sent: Arc<AtomicBool>) -> SdkBody {
        SdkBody::from_body_1_x(Sending {
            contents: self.clone(),
            next: 0,
            left: self.0.length,
            sent,
        })
    }
}

struct Sending {
    contents: Arriving,
    next: usize,
    left: u64,
    sent: Arc<AtomicBool>,
}
impl http_body::Body for Sending {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        let piece = std::task::ready!(self.contents.poll_piece(self.next, cx));
        Poll::Ready(match piece {
            Ok(piece) => {
                self.next += 1;
                self.left -= piece.len() as u64;
                if self.left == 0 {
                    self.sent.store(true, Relaxed);
                }
                Some(Ok(http_body::Frame::data(piece)))
            }
            Err(End::Complete) => None,
            Err(End::Broken) => Some(Err(std::io::Error::other(Permanent::new(
                "the source did not send all of it",
            )))),
        })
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

    #[tokio::test]
    async fn contents_are_sent_as_they_arrive_and_again_from_the_start() {
        let all = contents();
        let (mut intake, contents) = arriving(LENGTH as u64, ());
        let sent = Arc::<AtomicBool>::default();
        let mut body = contents.body(sent.clone());
        assert_eq!(body.content_length(), Some(LENGTH as u64));
        assert!(frame(&mut body).is_none());
        // Less than a piece waits for more.
        intake.take(&all[..PIECE - 1]);
        assert!(frame(&mut body).is_none());
        intake.take(&all[PIECE - 1..PIECE + 7]);
        let first = frame(&mut body).unwrap().unwrap().unwrap();
        assert_eq!(first, all[..PIECE]);
        assert!(frame(&mut body).is_none());
        assert_eq!(intake.missing(), (LENGTH - PIECE - 7) as u64);

        // A second attempt begins while the rest still arrives.
        drop(body);
        let mut hashed = Vec::new();
        let hash = contents.each(|piece| hashed.extend_from_slice(piece));
        let send = async {
            assert!(!sent.load(Relaxed));
            let mut body = ByteStream::new(contents.body(sent.clone()));
            let mut received = Vec::new();
            while let Some(bytes) = body.try_next().await.unwrap() {
                received.extend_from_slice(&bytes);
            }
            assert!(sent.load(Relaxed));
            received
        };
        let rest = ByteStream::from(all[PIECE + 7..].to_vec());
        let (filled, hashed_all, received, complete) =
            tokio::join!(intake.fill(rest), hash, send, contents.complete());
        filled.unwrap();
        assert!(hashed_all);
        assert!(received == all && hashed == all && complete.unwrap().concat() == all);
    }

    #[tokio::test]
    async fn contents_that_break_off_can_go_on_or_end_what_waits_for_them() {
        let all = contents();
        let (mut intake, contents) = arriving(LENGTH as u64, ());
        let half = ByteStream::from(all[..2 * PIECE].to_vec());
        let error = intake.fill(half).await.unwrap_err().to_string();
        assert!(error.contains("ended 131072 bytes early"), "{error}");
        let mut body = contents.body(Default::default());
        for _ in 0..2 {
            assert!(frame(&mut body).unwrap().unwrap().is_ok());
        }
        assert!(frame(&mut body).is_none());
        let more = ByteStream::from(all[PIECE..].to_vec());
        let error = intake.fill(more).await.unwrap_err().to_string();
        assert!(error.contains("more than"), "{error}");
        assert_eq!(intake.missing(), PIECE as u64 / 2);
        drop(intake);
        let error = frame(&mut body).unwrap().unwrap().unwrap_err();
        assert!(error.contains("did not send all of it"), "{error}");
        assert!(!contents.each(|_| ()).await);
        assert!(contents.complete().await.is_none());
    }

    #[tokio::test]
    async fn the_room_is_free_once_nothing_needs_the_contents() {
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        let room = budget.clone().try_acquire_owned().unwrap();
        let (mut intake, contents) = arriving(3, room);
        let body = contents.body(Default::default());
        intake.take(b"abc");
        drop(intake);
        assert_eq!(contents.complete().await.unwrap(), ["abc"]);
        drop(contents);
        assert_eq!(budget.available_permits(), 0);
        drop(body);
        assert_eq!(budget.available_permits(), 1);
    }

    #[tokio::test]
    async fn pieces_are_used_again_and_nothing_is_complete_at_once() {
        // Tests in the same process can use the same pieces.
        let addresses = |pieces: Vec<Bytes>| -> std::collections::BTreeSet<_> {
            pieces.iter().map(|piece| piece.as_ptr() as usize).collect()
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut again = 0;
        for _ in 0..20 {
            let (mut intake, contents) = arriving(LENGTH as u64, ());
            intake.take(&[7; LENGTH]);
            let used = addresses(contents.complete().await.unwrap());
            assert_eq!(used.len(), 3);
            again += used.intersection(&seen).count();
            seen.extend(used);
        }
        assert!(again >= 19, "{again}");
        let (_, empty) = arriving(0, ());
        assert!(empty.complete().await.unwrap().is_empty());
        assert!(frame(&mut empty.body(Default::default()))
            .unwrap()
            .is_none());
    }
}
