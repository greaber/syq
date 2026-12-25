//! Experimental streaming's write-reply collector. Data still travels through
//! the ordinary checked WriteRange operation. Replies are consumed as they
//! arrive, with constant-sized bookkeeping instead of a block-credit window.

use crate::proto::{Response, WireError};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Compare a single reader's progress with progress on the same file
/// over the lifetime of its stream.
pub(crate) struct DownloadPace {
    initial: u64,
    most_workers: usize,
    since: Instant,
    warmup: Duration,
}

impl DownloadPace {
    pub(crate) fn new(file_done: u64, workers: usize, latency: Duration) -> Self {
        Self {
            initial: file_done,
            most_workers: workers.max(1),
            since: Instant::now(),
            warmup: latency.saturating_mul(2),
        }
    }

    pub(crate) fn lagging(&mut self, file_done: u64, read: u64, workers: usize) -> bool {
        // Adding workers speeds up the file even when every reader is
        // healthy. Use the largest pool seen, even if it later shrinks.
        self.most_workers = self.most_workers.max(workers);
        file_done.saturating_sub(self.initial) > read.saturating_mul(2 * self.most_workers as u64)
            && self.since.elapsed() >= self.warmup
    }
}

/// Start the destination fence before draining the source, so independent
/// remote round trips overlap. Always finish both boundaries, even if either
/// one fails. Return destination send/join time without charging source drain
/// time to the worker's destination-wait diagnostic.
pub(crate) fn finish_range(
    source: &mut dyn crate::conn::Conn,
    destination: &mut dyn crate::conn::Conn,
    sent: u64,
) -> (anyhow::Result<u64>, anyhow::Result<()>, Duration) {
    let start = Instant::now();
    let fence = destination.fence_streaming_writes();
    let fence_wait = start.elapsed();
    let source = source.stop_read_stream();
    let start = Instant::now();
    let destination = destination.finish_streaming_writes(sent, fence);
    (source, destination, fence_wait + start.elapsed())
}

/// Only reduce the read limit. A late update can be behind the source's
/// current offset; it stops future reads but cannot recall queued frames.
pub(crate) fn shrink_limit(limit: &mut u64, end: u64) -> anyhow::Result<()> {
    anyhow::ensure!(end <= *limit, "read stream limit cannot increase");
    *limit = end;
    Ok(())
}

/// Observe a steal at the next consumer block boundary, without doing network
/// I/O under the scheduler lock. No per-block message or reply is required.
pub(crate) fn notify_shrunk_range(
    range: &crate::sched::RangeHandle,
    announced_end: &mut u64,
    source: &mut dyn crate::conn::Conn,
) -> anyhow::Result<bool> {
    let end = range.lock().unwrap().end;
    if end >= *announced_end {
        return Ok(false);
    }
    source.send(crate::proto::Request::ShrinkReadStream { end })?;
    *announced_end = end;
    Ok(true)
}

/// Drain source payload through the stop fence. These bytes were received but
/// not written, not a count of transport headers or retries.
pub(crate) fn drain_reads(
    mut receive: impl FnMut() -> anyhow::Result<Response>,
) -> anyhow::Result<u64> {
    let mut discarded = 0u64;
    let mut error = None;
    loop {
        match receive()? {
            Response::ReadStreamDone => return error.map_or(Ok(discarded), Err),
            Response::Block { data, .. } => discarded += data.len() as u64,
            Response::SparseBlock { len, .. } => discarded += u64::from(len),
            Response::EndpointError(e) => {
                error.get_or_insert_with(|| crate::conn::endpoint_error(e));
            }
            Response::Err(e) => {
                error.get_or_insert_with(|| anyhow::anyhow!(e));
            }
            _ => anyhow::bail!("unexpected response while stopping a read stream"),
        }
    }
}

/// Accept only the prefix still assigned to this worker. A concurrently
/// stolen suffix may already be in flight, but must never be written twice.
#[cfg(test)]
pub(crate) fn claim_block(
    range: &crate::sched::RangeHandle,
    off: u64,
    hash: &mut crate::proto::ContentDigest,
    data: &mut crate::proto::Payload,
) -> anyhow::Result<u64> {
    claim_block_with_digest(range, off, hash, data, crate::fsops::content_digest)
}

pub(crate) fn claim_block_with_digest(
    range: &crate::sched::RangeHandle,
    off: u64,
    hash: &mut crate::proto::ContentDigest,
    data: &mut crate::proto::Payload,
    mut digest: impl FnMut(&[u8]) -> crate::proto::ContentDigest,
) -> anyhow::Result<u64> {
    let mut assigned = range.lock().unwrap();
    let mut verified = false;
    loop {
        anyhow::ensure!(
            assigned.pos == off,
            "streamed block does not match the scheduler position"
        );
        let claimed = (data.len() as u64).min(assigned.end - assigned.pos);
        if claimed == 0 || claimed == data.len() as u64 {
            assigned.pos += claimed;
            return Ok(claimed);
        }

        // Steal holds the scheduler mutex while taking this range mutex.
        // Hash neither the full frame nor its prefix in that critical section.
        // Keep the original payload intact until the boundary is revalidated.
        drop(assigned);
        if !verified {
            anyhow::ensure!(
                digest(data) == *hash,
                "streamed block hash mismatch before splitting"
            );
            verified = true;
        }
        let prefix_hash = digest(&data[..claimed as usize]);
        assigned = range.lock().unwrap();
        anyhow::ensure!(
            assigned.pos == off,
            "streamed block does not match the scheduler position"
        );
        if claimed != (data.len() as u64).min(assigned.end - assigned.pos) {
            // A further steal or cancellation won the race with hashing.
            // Recompute only the smaller prefix, not the validated full frame.
            continue;
        }
        assigned.pos += claimed;
        drop(assigned);
        data.truncate(claimed as usize);
        *hash = prefix_hash;
        return Ok(claimed);
    }
}

/// As `claim_block_with_digest`, but for a `Response::SparseBlock` encoded as
/// allocated data extents over an implicit zero range.
pub(crate) fn claim_sparse_block_with_digest(
    range: &crate::sched::RangeHandle,
    off: u64,
    len: &mut u32,
    hash: &mut crate::proto::ContentDigest,
    extents: &mut Vec<crate::proto::SparseExtent>,
    mut digest_prefix: impl FnMut(u64, &[crate::proto::SparseExtent]) -> crate::proto::ContentDigest,
) -> anyhow::Result<u64> {
    let full_len = u64::from(*len);
    let mut assigned = range.lock().unwrap();
    let mut verified = false;
    loop {
        anyhow::ensure!(
            assigned.pos == off,
            "streamed block does not match the scheduler position"
        );
        let claimed = full_len.min(assigned.end - assigned.pos);
        if claimed == 0 || claimed == full_len {
            assigned.pos += claimed;
            return Ok(claimed);
        }

        drop(assigned);
        if !verified {
            anyhow::ensure!(
                digest_prefix(full_len, extents) == *hash,
                "streamed block hash mismatch before splitting"
            );
            verified = true;
        }
        let prefix_hash = digest_prefix(claimed, extents);
        assigned = range.lock().unwrap();
        anyhow::ensure!(
            assigned.pos == off,
            "streamed block does not match the scheduler position"
        );
        if claimed != full_len.min(assigned.end - assigned.pos) {
            continue;
        }
        assigned.pos += claimed;
        drop(assigned);
        let claimed_u32 = claimed as u32;
        extents.retain_mut(|extent| {
            if extent.off >= claimed_u32 {
                return false;
            }
            let max_data = (claimed_u32 - extent.off) as usize;
            if extent.data.len() > max_data {
                extent.data.truncate(max_data);
            }
            true
        });
        *len = claimed_u32;
        *hash = prefix_hash;
        return Ok(claimed);
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Failure {
    Endpoint(WireError),
    Rejected(String),
    Transport(String),
}

#[derive(Clone, Default)]
pub(crate) struct Completions {
    pub count: u64,
    pub error: Option<Failure>,
    pub fenced: bool,
}

impl Completions {
    pub fn record(&mut self, response: &Response) {
        self.count += 1;
        let error = match response {
            Response::Ok => return,
            Response::EndpointError(error) => Failure::Endpoint(error.clone()),
            Response::Err(error) => Failure::Rejected(error.clone()),
            _ => Failure::Transport("unexpected response to a streaming write".into()),
        };
        self.error.get_or_insert(error);
    }
}

/// One connection reader can collect acknowledgments for successive ranges.
/// Outside a range it sends ordinary replies through the connection's queue.
#[derive(Default)]
pub(crate) struct WriteReplyState {
    collecting: AtomicBool,
    active: Mutex<Option<Completions>>,
    /// How many succeeded before any failed. It stays known after they have ended.
    written: AtomicU64,
}

impl WriteReplyState {
    pub fn begin(self: &Arc<Self>) -> anyhow::Result<WriteReplies> {
        let mut active = self.active.lock().unwrap();
        anyhow::ensure!(active.is_none(), "streaming writes already active");
        *active = Some(Completions::default());
        self.written.store(0, Ordering::Relaxed);
        self.collecting.store(true, Ordering::Release);
        Ok(WriteReplies(self.clone()))
    }

    pub fn written(&self) -> u64 {
        self.written.load(Ordering::Relaxed)
    }

    /// Consume write acknowledgments directly on the connection reader.
    /// Forward the fence and transport failures to wake the usual receiver.
    pub fn collect(&self, reply: Result<&Response, &io::Error>) -> bool {
        if !self.collecting.load(Ordering::Acquire) {
            return false;
        }
        let mut active = self.active.lock().unwrap();
        let Some(state) = active.as_mut() else {
            return false;
        };
        match reply {
            Ok(Response::WriteStreamDone) => state.fenced = true,
            Err(error) => state.error = Some(Failure::Transport(error.to_string())),
            Ok(response) => {
                state.record(response);
                if state.error.is_none() {
                    self.written.store(state.count, Ordering::Relaxed);
                }
                return true;
            }
        }
        self.collecting.store(false, Ordering::Release);
        false
    }
}

pub(crate) struct WriteReplies(Arc<WriteReplyState>);

impl WriteReplies {
    pub fn status(&self) -> Completions {
        self.0.active.lock().unwrap().as_ref().unwrap().clone()
    }
}

impl Drop for WriteReplies {
    fn drop(&mut self) {
        let mut active = self.0.active.lock().unwrap();
        self.0.collecting.store(false, Ordering::Release);
        *active = None;
    }
}

#[cfg(test)]
mod tests;
