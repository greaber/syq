//! Callback admission and completion, independent of byte-stream EOF.
use super::channel::{Channel, Message};
use super::{Slot, Slots};
use crate::descriptor_copy::fd::Descriptor;
use crate::progress::Progress;
use anyhow::Result;
use bytes::Bytes;
use std::{
    fs::File,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
};

pub(crate) struct Payload {
    channel: Arc<Channel>,
    slots: Option<Arc<Slots>>,
    progress: Arc<Progress>,
    id: u64,
    started: AtomicBool,
    completed: AtomicBool,
}
impl Payload {
    pub(super) fn new(
        channel: Arc<Channel>,
        id: u64,
        slots: Option<Arc<Slots>>,
        progress: Arc<Progress>,
    ) -> Self {
        Self {
            channel,
            slots,
            progress,
            id,
            started: AtomicBool::new(false),
            completed: AtomicBool::new(false),
        }
    }
    pub(crate) fn batched(&self) -> bool {
        self.slots.is_some()
    }

    pub(crate) fn pipelined(&self) -> bool {
        self.batched() && self.channel.pipeline
    }

    pub(crate) fn short_batches(&self) -> bool {
        self.pipelined() && self.channel.short.is_some()
    }

    async fn exchange(&self, data: Option<Bytes>, cancelled: &AtomicBool) -> Result<Option<Bytes>> {
        let Some(batch) = self.channel.short.as_ref().filter(|_| self.pipelined()) else {
            return Ok(None);
        };
        anyhow::ensure!(!cancelled.load(Relaxed), "stream cancelled");
        if !batch.offer(data.is_none()) {
            return Ok(None);
        }
        let data = batch.request(&self.channel, self.id, data).await?;
        if data.is_none() {
            // The client is waiting for descriptors. Even if opening
            // the pipe fails, send its terminal error.
            self.started.store(true, Relaxed);
        }
        Ok(data)
    }

    /// Some bytes (possibly empty) mean the producer returned successfully.
    /// None means to open the two streaming descriptors as usual.
    pub(crate) async fn produce(&self, cancelled: &AtomicBool) -> Result<Option<Bytes>> {
        self.exchange(None, cancelled).await
    }

    /// Only offer a complete, validated payload. The reply acknowledges
    /// receipt or requests a real descriptor for the very same bytes.
    pub(crate) async fn consume(&self, data: Bytes, cancelled: &AtomicBool) -> Result<bool> {
        anyhow::ensure!(
            data.len() <= crate::descriptor_copy::batch::BYTES,
            "oversized callback batch entry"
        );
        Ok(self.exchange(Some(data), cancelled).await?.is_some())
    }

    pub(crate) async fn admit(&self) -> Option<Slot> {
        match &self.slots {
            Some(slots) => Some(slots.admit(&self.progress).await),
            None => None,
        }
    }
    pub(crate) fn open(
        &self,
        upload: bool,
        cancelled: Arc<AtomicBool>,
    ) -> Result<(Descriptor, Descriptor)> {
        anyhow::ensure!(!cancelled.load(Relaxed), "stream cancelled");
        // Each payload has one direction. Pipes also reuse the descriptor
        // engine's bounded capacity hint, reducing producer/consumer wakeups.
        let ((reader, writer), (commit, acknowledge)) =
            crate::process::with_inheritance_guard(|| {
                Ok::<_, std::io::Error>((std::io::pipe()?, UnixStream::pair()?))
            })?;
        let (reader, writer) = (
            File::from(OwnedFd::from(reader)),
            File::from(OwnedFd::from(writer)),
        );
        let (native, callback) = if upload {
            (reader, writer)
        } else {
            (writer, reader)
        };
        let descriptor = Descriptor::owned(native, upload, cancelled.clone())?;
        let commit = Descriptor::owned(File::from(OwnedFd::from(commit)), true, cancelled)?;
        self.channel.send(
            Message::Start {
                entry: self.id,
                direction: if upload { "produce" } else { "consume" },
            },
            &[callback.as_raw_fd(), acknowledge.as_raw_fd()],
        )?;
        self.started.store(true, Relaxed);
        Ok((descriptor, commit))
    }
    pub(crate) fn transferred(&self, error: Option<&anyhow::Error>) -> Result<()> {
        if self.started.load(Relaxed) && !self.completed.swap(true, Relaxed) {
            self.channel.send(
                Message::Transferred {
                    entry: self.id,
                    error: error.map(|e| format!("{e:#}")),
                },
                &[],
            )?;
        }
        Ok(())
    }
}
