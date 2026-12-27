//! Versioned subprocess control socket. Payload bytes use separately owned FDs.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd, RawFd},
    os::unix::net::UnixStream,
    sync::Mutex,
};

const VERSION: u64 = 1;
const MAX_FRAME: usize = 65536;
pub(super) const BATCH_RECEIPT: bool = cfg!(target_os = "macos");

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(super) enum Message<'a> {
    Hello {
        version: u64,
    },
    Batch,
    Start {
        entry: u64,
        direction: &'a str,
    },
    Transferred {
        entry: u64,
        error: Option<String>,
    },
    End {
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        interrupted: bool,
    },
}
#[derive(Deserialize)]
struct Hello {
    version: u64,
    #[serde(default)]
    pipeline: Option<bool>,
    max_callbacks: Option<usize>,
    #[serde(default)]
    short_batches: bool,
    #[serde(default)]
    batch_receipt: bool,
}

pub(super) struct Channel {
    socket: Mutex<UnixStream>,
    /// The client can accept a new callback before an earlier upload's
    /// transferred message, once it has committed and closed both FDs.
    pub pipeline: bool,
    /// With an explicit false, batch within the original entry bound.
    pub batch: bool,
    /// Opt in separately from pipelining. Older callback pools cannot
    /// necessarily run additional producer/consumer pairs concurrently.
    pub maximum: Option<usize>,
    /// Clients that understand short batches also stop queued callbacks
    /// on an interrupted end, even when every entry uses pipes.
    pub report_interruption: bool,
    pub short: Option<super::batch::Batch>,
    pub cancelled: tokio::sync::watch::Sender<bool>,
}

#[cfg(test)]
impl super::Payload {
    /// The control socket after the Python SDK requested a fixed count.
    pub(crate) fn fixed_for_test(
        progress: std::sync::Arc<crate::progress::Progress>,
    ) -> (Self, UnixStream) {
        let (socket, peer) = UnixStream::pair().unwrap();
        let channel = Channel {
            socket: Mutex::new(socket),
            pipeline: false,
            batch: true,
            maximum: None,
            report_interruption: false,
            short: None,
            cancelled: Default::default(),
        };
        (
            Self::new(
                channel.into(),
                0,
                Some(super::Slots::new(4, None)),
                progress,
            ),
            peer,
        )
    }
}

impl Channel {
    pub fn connect(fd: RawFd) -> Result<Self> {
        // Take ownership before any helper can inherit the stream control socket.
        ensure!(
            fd > 2,
            "stream mapping control descriptor must be greater than 2"
        );
        ensure!(
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != -1,
            "protect stream mapping control descriptor: {}",
            std::io::Error::last_os_error()
        );
        let descriptor = unsafe { File::from_raw_fd(fd) };
        let socket = UnixStream::from(std::os::fd::OwnedFd::from(descriptor));
        socket
            .peer_addr()
            .context("stream mapping control descriptor must be a connected Unix socket")?;
        let mut channel = Self {
            socket: Mutex::new(socket),
            pipeline: false,
            batch: false,
            maximum: None,
            report_interruption: false,
            short: None,
            cancelled: Default::default(),
        };
        channel.send(Message::Hello { version: VERSION }, &[])?;
        let mut socket = channel.socket.lock().unwrap();
        let (marker, descriptors) = crate::descriptor_broker::receive_message(&socket, 1)?;
        ensure!(
            marker == b"S" && descriptors.is_empty(),
            "invalid stream mapping handshake"
        );
        let mut length = [0; 4];
        socket.read_exact(&mut length)?;
        let length = u32::from_be_bytes(length) as usize;
        ensure!(
            length > 0 && length <= MAX_FRAME,
            "invalid stream mapping handshake length"
        );
        let mut body = vec![0; length];
        socket.read_exact(&mut body)?;
        let hello: Hello = serde_json::from_slice(&body)?;
        ensure!(
            hello.version == VERSION,
            "unsupported stream mapping protocol version"
        );
        drop(socket);
        channel.pipeline = hello.pipeline.unwrap_or(false);
        channel.batch = hello.pipeline.is_some();
        channel.report_interruption = hello.short_batches && channel.pipeline;
        if channel.report_interruption && (!BATCH_RECEIPT || hello.batch_receipt) {
            channel.short = Some(super::batch::Batch::default());
        }
        if let Some(maximum) = hello.max_callbacks {
            ensure!(
                channel.pipeline && (1..=256).contains(&maximum),
                "max_callbacks needs pipeline and a maximum from 1 to 256"
            );
            channel.maximum = Some(maximum);
        }
        Ok(channel)
    }
    pub fn send(&self, message: Message<'_>, descriptors: &[RawFd]) -> Result<()> {
        let mut frame = Vec::with_capacity(128);
        frame.extend_from_slice(b"S\0\0\0\0");
        serde_json::to_writer(&mut frame, &message)?;
        let length = frame.len() - 5;
        ensure!(
            length <= MAX_FRAME,
            "stream mapping control message is too large"
        );
        frame[1..5].copy_from_slice(&(length as u32).to_be_bytes());
        let mut socket = self.socket.lock().unwrap();
        if descriptors.is_empty() {
            socket.write_all(&frame)?;
        } else {
            // Keep the marker separate. A short write of the body must
            // never send SCM_RIGHTS twice.
            crate::descriptor_broker::send_message(socket.as_raw_fd(), b"S", descriptors)?;
            socket.write_all(&frame[1..])?;
        }
        Ok(())
    }
}
