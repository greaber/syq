//! Callback admission and completion, independent of byte-stream EOF.
use super::channel::{Channel, Message};
use crate::descriptor_copy::fd::Descriptor;
use anyhow::Result;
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
    slots: Option<Arc<tokio::sync::Semaphore>>,
    id: u64,
    started: AtomicBool,
    completed: AtomicBool,
}
impl Payload {
    pub(super) fn new(
        channel: Arc<Channel>,
        id: u64,
        slots: Option<Arc<tokio::sync::Semaphore>>,
    ) -> Self {
        Self {
            channel,
            slots,
            id,
            started: AtomicBool::new(false),
            completed: AtomicBool::new(false),
        }
    }
    pub(crate) fn pipelined(&self) -> bool {
        self.slots.is_some()
    }
    pub(crate) async fn admit(&self) -> Result<Option<tokio::sync::OwnedSemaphorePermit>> {
        match &self.slots {
            Some(slots) => Ok(Some(slots.clone().acquire_owned().await?)),
            None => Ok(None),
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
