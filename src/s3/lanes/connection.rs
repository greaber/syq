//! A connection that carries many requests, with as few system calls and copies as it takes.
use crate::conn::{ASKS, ASKS_EVERY};
use rustls::{pki_types::ServerName, ClientConfig, ClientConnection};
use std::{
    io::{self, IoSlice, Read as _, Write},
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};
use tokio::{
    io::{AsyncRead as _, AsyncWrite as _, ReadBuf},
    net::TcpStream,
};

pub(super) struct Connection {
    tcp: TcpStream,
    /// Or plain HTTP, which then waits in `output` to be sent.
    tls: Option<Box<ClientConnection>>,
    output: Vec<u8>,
    sent: usize,
    /// Since everything had gone to the system: the bytes and the times that [`Self::send`] was
    /// called with, and the bytes that have gone.
    queued: usize,
    sends: usize,
    left: usize,
    /// What the service has sent, and how much of that has been used.
    input: Vec<u8>,
    used: usize,
    /// It sends nothing more.
    ended: bool,
}

/// Lets rustls write to a socket that is not ready.
struct Writer<'a, 'b>(&'a mut TcpStream, &'a mut Context<'b>);
fn now<T>(result: Poll<io::Result<T>>) -> io::Result<T> {
    match result {
        Poll::Ready(result) => result,
        Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
    }
}
impl Write for Writer<'_, '_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        now(Pin::new(&mut *self.0).poll_write(self.1, bytes))
    }
    fn write_vectored(&mut self, bytes: &[IoSlice<'_>]) -> io::Result<usize> {
        now(Pin::new(&mut *self.0).poll_write_vectored(self.1, bytes))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Connection {
    pub fn new(
        tcp: TcpStream,
        tls: Option<(Arc<ClientConfig>, ServerName<'static>)>,
    ) -> io::Result<Self> {
        let tls = tls.map(|(config, name)| ClientConnection::new(config, name));
        let mut tls = tls.transpose().map_err(io::Error::other)?;
        if let Some(tls) = &mut tls {
            // Callers bound what they have sent at a time.
            tls.set_buffer_limit(None);
        }
        // A connection is good without that.
        let asks = socket2::TcpKeepalive::new()
            .with_time(ASKS_EVERY)
            .with_interval(ASKS_EVERY)
            .with_retries(ASKS);
        let _ = socket2::SockRef::from(&tcp).set_tcp_keepalive(&asks);
        let _ = tcp.set_nodelay(true);
        Ok(Self {
            tcp,
            tls: tls.map(Box::new),
            output: Vec::new(),
            sent: 0,
            queued: 0,
            sends: 0,
            left: 0,
            input: Vec::new(),
            used: 0,
            ended: false,
        })
    }

    /// Whether requests can go out.
    pub fn is_ready(&self) -> bool {
        self.tls.as_ref().is_none_or(|tls| !tls.is_handshaking())
    }

    /// Whether the service sends nothing more.
    pub fn has_ended(&self) -> bool {
        self.ended
    }

    /// What the service has sent and nobody has used yet.
    pub fn unused(&self) -> &[u8] {
        &self.input[self.used..]
    }

    pub fn uses(&mut self, bytes: usize) {
        self.used += bytes;
        debug_assert!(self.used <= self.input.len());
    }

    /// Take what the service has sent, by way of `buffer`, which connections share. Ready once
    /// there was something, or it has ended.
    pub fn poll_fill(&mut self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<()>> {
        if self.ended {
            return Poll::Pending;
        }
        let mut read = ReadBuf::new(buffer);
        ready!(Pin::new(&mut self.tcp).poll_read(cx, &mut read))?;
        let mut read = read.filled();
        if self.used > 0 {
            // Little is left here, if anything: the start of an answer.
            self.input.drain(..self.used);
            self.used = 0;
        }
        if read.is_empty() {
            self.ended = true;
            return Poll::Ready(Ok(()));
        }
        let Some(tls) = &mut self.tls else {
            self.input.extend_from_slice(read);
            return Poll::Ready(Ok(()));
        };
        while !read.is_empty() {
            tls.read_tls(&mut read)?;
            let state = tls.process_new_packets().map_err(|error| {
                // Tell the service why before the connection ends, if that is possible.
                let _ = tls.write_tls(&mut Writer(&mut self.tcp, cx));
                io::Error::new(io::ErrorKind::InvalidData, error)
            })?;
            let more = state.plaintext_bytes_to_read();
            if more > 0 {
                let before = self.input.len();
                self.input.resize(before + more, 0);
                tls.reader().read_exact(&mut self.input[before..])?;
            }
            // It may close what it sends before the socket ends.
            if state.peer_has_closed() {
                self.ended = true;
                break;
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Have `parts` sent after everything before them.
    pub fn send(&mut self, parts: &[IoSlice<'_>]) -> io::Result<()> {
        if self.is_sent() {
            (self.queued, self.sends, self.left) = (0, 0, 0);
        }
        self.queued += parts.iter().map(|part| part.len()).sum::<usize>();
        self.sends += 1;
        let Some(tls) = &mut self.tls else {
            if self.sent == self.output.len() {
                self.output.clear();
                self.sent = 0;
            }
            for part in parts {
                self.output.extend_from_slice(part);
            }
            return Ok(());
        };
        let mut whole: usize = parts.iter().map(|part| part.len()).sum();
        let written = tls.writer().write_vectored(parts)?;
        if written < whole {
            // It takes everything without a limit. If not, the rest goes one by one.
            whole = written;
            let mut writer = tls.writer();
            for part in parts {
                let skip = whole.min(part.len());
                whole -= skip;
                writer.write_all(&part[skip..])?;
            }
        }
        Ok(())
    }

    /// Where everything that waits by now ends, but for the last `bytes`. That is what
    /// [`Self::has_left`] goes by.
    pub fn place_before(&self, bytes: usize) -> usize {
        // TLS puts a little around each of its records, which hold this much at the most.
        const AROUND: usize = 32;
        const RECORD: usize = 16 << 10;
        let end = self.queued - bytes;
        match self.tls {
            Some(_) => end + AROUND * (end / RECORD + self.sends),
            None => end,
        }
    }

    /// Whether it is certain that what ends at this `place` has gone to the system.
    pub fn has_left(&self, place: usize) -> bool {
        self.left >= place || self.is_sent()
    }

    /// Whether everything has gone to the system.
    pub fn is_sent(&self) -> bool {
        match &self.tls {
            Some(tls) => !tls.wants_write(),
            None => self.sent == self.output.len(),
        }
    }

    /// Ready once everything has gone to the system.
    pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.is_sent() {
            let mut writer = Writer(&mut self.tcp, cx);
            let written = match &mut self.tls {
                Some(tls) => tls.write_tls(&mut writer),
                None => writer.write(&self.output[self.sent..]),
            };
            match written {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(n) => {
                    self.left += n;
                    if self.tls.is_none() {
                        self.sent += n;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        Poll::Ready(Ok(()))
    }
}
