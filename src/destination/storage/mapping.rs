//! A pipe containing the selection can pause indefinitely while the engine
//! needs signatures for earlier entries. Read them independently. A single
//! writer sends both kinds of messages, so neither can split a frame.
use super::{batches, read_framed, write_message, SigningReply, SigningRequest, MAX_MESSAGE};
use crate::s3::MappingRecord;
use anyhow::{bail, ensure, Context, Result};
use std::{
    io::Write,
    os::unix::net::UnixStream,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
};

// Keep several groups in flight on a long link. Credits count records,
// independently of how many fit into a frame.
pub(super) const GROUP: usize = 1024;
const GROUPS: usize = 4;
pub(super) const CAPACITY: usize = GROUPS * GROUP;

enum Event {
    Request(Result<SigningRequest>),
    Record(Result<MappingRecord>),
}

pub(super) struct Inputs {
    socket: UnixStream,
    cancelled: Arc<AtomicBool>,
    events: mpsc::Receiver<Event>,
    credit: mpsc::SyncSender<()>,
    outstanding: usize,
    ended: bool,
}

impl Drop for Inputs {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
        let _ = self.socket.shutdown(std::net::Shutdown::Read);
    }
}

impl Inputs {
    pub(super) fn start(socket: UnixStream, args: Box<crate::cli::Args>) -> Result<Self> {
        let (send, events) = mpsc::sync_channel(128);
        let (credit, grants) = mpsc::sync_channel(GROUPS);
        let cancelled = Arc::new(AtomicBool::new(false));
        let inputs = Self {
            socket,
            cancelled: cancelled.clone(),
            events,
            credit,
            outstanding: 0,
            ended: false,
        };
        let mut reader = inputs.socket.try_clone()?;
        let requests = send.clone();
        std::thread::Builder::new()
            .name("syq-signing-requests".into())
            .spawn(move || loop {
                let request = read_framed(&mut reader, MAX_MESSAGE, "storage signing request");
                let last = matches!(request, Err(_) | Ok(SigningRequest::Finish));
                if requests.send(Event::Request(request)).is_err() || last {
                    break;
                }
            })?;
        // Like the local mapping reader, never join a thread that could
        // be blocked on a user's pipe. It holds no session or SSH handle.
        std::thread::Builder::new()
            .name("syq-mapping".into())
            .spawn(move || {
                let mut left = CAPACITY;
                let mut emit = |record| {
                    if left == 0 {
                        grants.recv().context("storage mapping cancelled")?;
                        left = GROUP;
                    }
                    left -= 1;
                    send.send(Event::Record(Ok(record)))
                        .map_err(|_| anyhow::anyhow!("storage mapping cancelled"))
                };
                if let Err(error) = crate::s3::read_mapping(&args, &cancelled, &mut emit)
                    .and_then(|()| emit(MappingRecord::End))
                {
                    let _ = send.send(Event::Record(Err(error)));
                }
            })?;
        Ok(inputs)
    }

    pub(super) fn next(&mut self, stream: &mut impl Write) -> Result<SigningRequest> {
        loop {
            let mut event = self.events.recv().context("storage mapping stopped")?;
            let mut records = Vec::new();
            let request = loop {
                match event {
                    Event::Request(request) => break Some(request?),
                    Event::Record(Ok(record)) => {
                        self.ended = matches!(record, MappingRecord::End);
                        records.push(record);
                    }
                    Event::Record(Err(error)) => {
                        // Diagnostics may name a local file.
                        crate::output::diagnostic!("syq: {error:#}");
                        let _ = write_message(
                            stream,
                            &SigningReply::Error("cannot read the storage mapping".into()),
                        );
                        return Err(error);
                    }
                }
                if records.len() == 128 {
                    break None;
                }
                let Ok(next) = self.events.try_recv() else {
                    break None;
                };
                event = next;
            };
            self.outstanding += records.len();
            for range in batches(&records, |batch| {
                serde_json::to_vec(&SigningReply::Mapping(batch.to_vec()))
            })? {
                write_message(stream, &SigningReply::Mapping(records[range].to_vec()))?;
            }
            match request {
                None => {}
                Some(SigningRequest::More) => {
                    ensure!(
                        self.outstanding >= GROUP,
                        "unexpected storage mapping credit"
                    );
                    self.outstanding -= GROUP;
                    // The reader can have finished with the last few
                    // entries still buffered here or on the wire.
                    if let Err(mpsc::TrySendError::Full(())) = self.credit.try_send(()) {
                        bail!("excess storage mapping credit");
                    }
                }
                Some(SigningRequest::Finish) if !self.ended => {
                    bail!("storage mapping stopped early")
                }
                Some(request) => return Ok(request),
            }
        }
    }
}
