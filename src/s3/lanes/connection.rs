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

/// More than this is not kept for what comes next.
const MUCH: usize = 16 << 10;

pub(super) struct Connection {
    tcp: TcpStream,
    /// None for plain HTTP.
    tls: Option<Box<ClientConnection>>,
    /// What has yet to go to the system, encrypted if it has to be, how much of that has gone, and
    /// where it ends in all that was ever sent.
    output: Vec<u8>,
    sent: usize,
    end: u64,
    /// What the service has sent, and how much of that has been used.
    input: Vec<u8>,
    used: usize,
    /// It sends nothing more.
    ended: bool,
    /// What has come from there in all.
    received: u64,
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
            end: 0,
            input: Vec::new(),
            used: 0,
            ended: false,
            received: 0,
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

    /// Nobody needs it after all. So nothing more goes out for it, not even what was lost, and it does
    /// not keep its local port.
    pub fn cut_off(&self) {
        let _ = socket2::SockRef::from(&self.tcp).set_linger(Some(std::time::Duration::ZERO));
    }

    /// How many bytes have come from the service so far.
    pub fn received(&self) -> u64 {
        self.received
    }

    /// What the service has sent and nobody has used yet.
    pub fn unused(&self) -> &[u8] {
        &self.input[self.used..]
    }

    pub fn uses(&mut self, bytes: usize) {
        self.used += bytes;
        debug_assert!(self.used <= self.input.len());
        if self.used == self.input.len() {
            // There can be many connections, and few of them get something at a time.
            (self.input, self.used) = (Vec::new(), 0);
        }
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
        self.received += read.len() as u64;
        if self.used > 0 {
            // Little is left here: the start of an answer.
            self.input.drain(..self.used);
            self.used = 0;
            if self.input.capacity() > MUCH {
                self.input.shrink_to(MUCH);
            }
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
            let state = match tls.process_new_packets() {
                Ok(state) => state,
                Err(error) => {
                    // Tell the service why before the connection ends, if that is possible.
                    let _ = self.poll_flush(cx);
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)));
                }
            };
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

    /// About so many bytes will be sent next.
    pub fn expect(&mut self, bytes: usize) {
        // TLS adds a little to each request.
        self.output.reserve(bytes + bytes / 32 + 64);
    }

    /// Have `parts` sent after everything before them. Returns where they end, for
    /// [`Self::has_left`].
    pub fn send(&mut self, parts: &[IoSlice<'_>]) -> io::Result<u64> {
        let Some(tls) = &mut self.tls else {
            for part in parts {
                self.output.extend_from_slice(part);
                self.end += part.len() as u64;
            }
            return Ok(self.end);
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
        self.gather()?;
        Ok(self.end)
    }

    /// Take what TLS has to send.
    fn gather(&mut self) -> io::Result<()> {
        if let Some(tls) = &mut self.tls {
            let before = self.output.len();
            while tls.wants_write() {
                tls.write_tls(&mut self.output)?;
            }
            self.end += (self.output.len() - before) as u64;
        }
        Ok(())
    }

    /// Whether everything up to this place has gone to the system.
    pub fn has_left(&self, place: u64) -> bool {
        place <= self.end - self.unsent() as u64
    }

    /// How much has yet to go to the system.
    pub fn unsent(&self) -> usize {
        self.output.len() - self.sent
    }

    /// Whether everything has gone to the system.
    pub fn is_sent(&self) -> bool {
        self.sent == self.output.len() && self.tls.as_ref().is_none_or(|tls| !tls.wants_write())
    }

    /// Ready once everything has gone to the system.
    pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.gather()?;
        while self.sent < self.output.len() {
            let rest = &self.output[self.sent..];
            match ready!(Pin::new(&mut self.tcp).poll_write(cx, rest)) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(n) => self.sent += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        // There can be many connections, and few of them have something to send at a time.
        (self.output, self.sent) = (Vec::new(), 0);
        Poll::Ready(Ok(()))
    }
}
