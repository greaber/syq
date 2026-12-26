//! A pipe containing the selection can pause indefinitely while the engine
//! needs signatures for earlier entries. Read them independently. A single
//! writer sends both kinds of messages, so neither can split a frame.
use super::{read_framed, write_encoded, write_message, SigningReply, SigningRequest, MAX_MESSAGE};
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

// Most batches fit in one frame. Serialize those only once, without
// copying the paths. Long or heavily escaped keys can require a split.
fn write_records(stream: &mut impl Write, records: Vec<MappingRecord>) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    let reply = SigningReply::Mapping(records);
    let bytes = serde_json::to_vec(&reply)?;
    if bytes.len() <= MAX_MESSAGE {
        return write_encoded(stream, &bytes, MAX_MESSAGE, "storage mapping");
    }
    let SigningReply::Mapping(mut records) = reply else {
        unreachable!()
    };
    ensure!(
        records.len() > 1,
        "storage mapping record exceeds the message limit"
    );
    let rest = records.split_off(records.len() / 2);
    write_records(stream, records)?;
    write_records(stream, rest)
}

enum Event {
    Request(Result<SigningRequest>),
    Record(Result<MappingRecord>),
}

pub(crate) struct Selection {
    pub requests: UnixStream,
    pub args: Box<crate::cli::Args>,
    pub results: Option<Arc<crate::results::ResultsWriter>>,
}

pub(super) struct Inputs {
    socket: UnixStream,
    cancelled: Arc<AtomicBool>,
    events: mpsc::Receiver<Event>,
    results: Option<Arc<crate::results::ResultsWriter>>,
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
    pub(super) fn start(selection: Selection) -> Result<Self> {
        let Selection {
            requests: mut socket,
            args,
            results,
        } = selection;
        // A launcher missing this build can exit after the openings fit
        // into its input pipe. Only the matching engine asks for entries.
        // Until then even a one-shot descriptor must be safe to retry.
        ensure!(
            matches!(
                read_framed(&mut socket, MAX_MESSAGE, "storage mapping request")?,
                SigningRequest::More
            ),
            "expected the initial storage mapping request"
        );
        let (send, events) = mpsc::sync_channel(128);
        let (credit, grants) = mpsc::sync_channel(GROUPS);
        let cancelled = Arc::new(AtomicBool::new(false));
        let inputs = Self {
            socket,
            cancelled: cancelled.clone(),
            events,
            results,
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
        'events: loop {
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
                        if let Some(writer) = &self.results {
                            let mut record = serde_json::json!({
                                "type": "error",
                                "message": format!("syq: {error:#}"),
                            });
                            let (class, os_kind) = crate::transfer::copy_error_details(&error);
                            if let Some(class) = class {
                                record["class"] = class.into();
                            }
                            if let Some(kind) = os_kind {
                                record["os_kind"] = kind.into();
                            }
                            writer.emit_value(record);
                        }
                        // Earlier work may still need signatures, for
                        // instance to abort a multipart upload.
                        write_message(stream, &SigningReply::MappingFailed)?;
                        continue 'events;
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
            write_records(stream, records)?;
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

#[test]
fn long_escaped_keys_split_across_frames_without_splitting_an_entry() {
    let src = "é".repeat(512).into_bytes();
    let dst = "\t".repeat(1024).into_bytes();
    let records = (1..=128)
        .map(|line| {
            MappingRecord::Entry(
                line,
                Box::new(crate::mapping::ManifestEntry {
                    src: src.clone(),
                    dst: dst.clone(),
                    size: Some(line),
                    s3_last_modified: None,
                    kind: None,
                    expected_hash: None,
                    metadata: None,
                }),
            )
        })
        .collect();
    let mut bytes = vec![];
    write_records(&mut bytes, records).unwrap();
    assert!(bytes.len() > MAX_MESSAGE);
    let mut input = bytes.as_slice();
    let mut count = 0;
    while !input.is_empty() {
        let SigningReply::Mapping(batch) =
            read_framed(&mut input, MAX_MESSAGE, "storage mapping").unwrap()
        else {
            panic!("expected a mapping");
        };
        for record in batch {
            count += 1;
            let MappingRecord::Entry(line, entry) = record else {
                panic!("expected an entry")
            };
            assert_eq!(line, count);
            assert_eq!(entry.src, src);
            assert_eq!(entry.dst, dst);
            assert_eq!(entry.size, Some(line));
        }
    }
    assert_eq!(count, 128);
}
