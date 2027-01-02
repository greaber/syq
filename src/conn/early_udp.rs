//! A UDP listener that the server opens with the Hello of a copy's control connection.
//!
//! Asking for one in its turn takes a round trip, and a second one goes to finding out
//! whether UDP gets through. The server opens this one before it answers the Hello, and the
//! answer, which comes over SSH, has all that data connections need. So the files of a small
//! copy can leave together with its first request (`fsops::arriving`), without knowing whether
//! they get there.
//!
//! The same listener then serves the copy's workers, if it gets some (`RequestedUdp`).
//!
//! Where the server is and how long a round trip takes, syq knows from the TCP connection that
//! it has made for ssh. It does not ask for a listener where the last copy found the server to
//! be near, nor use one that turns out to be.

use super::memory::{Memory, Way};
use super::*;
use crate::proto::{EarlyUdp, EarlyUdpListener, FileAhead};
use std::net::UdpSocket;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use syq_proto::udp;

/// The server closes the listener if nothing comes for half a minute. Workers that begin later
/// than this ask for another one.
const LASTS: Duration = Duration::from_secs(20);

/// The listener of one copy.
#[derive(Debug, Default)]
pub(crate) struct Early(Mutex<State>);

#[derive(Debug, Default)]
struct State {
    /// The ports it may have. None if the copy has no use for it.
    ports: Option<(u16, u16)>,
    /// Ports of ours that the server was asked to have its firewall let in: for the probes
    /// of the way, and for the files that leave before these. None before the first Hello.
    own: Option<[OwnPort; 2]>,
    /// The listener, and when the answer came.
    open: Option<(EarlyUdpListener, Instant)>,
}

#[derive(Debug, Default)]
struct OwnPort {
    number: Option<u16>,
    sockets: Vec<UdpSocket>,
}

impl OwnPort {
    fn new() -> Self {
        let bound = udp::bind(0, 0, false).ok();
        let (number, sockets) = bound.map_or((None, Vec::new()), |(it, own)| (Some(it), own));
        Self { number, sockets }
    }
}

impl Early {
    /// The control connection is to ask for one of these `ports`.
    pub(crate) fn want(&self, ports: (u16, u16)) {
        self.0.lock().unwrap().ports = Some(ports);
    }

    /// What its Hello says of that. Another one can follow if the server lacks the helper.
    pub(super) fn ask(&self) -> Option<EarlyUdp> {
        let mut state = self.0.lock().unwrap();
        let (port_lo, port_hi) = state.ports?;
        let own = state
            .own
            .get_or_insert_with(|| [OwnPort::new(), OwnPort::new()]);
        Some(EarlyUdp {
            port_lo,
            port_hi,
            client_ports: own.iter().filter_map(|own| own.number).collect(),
        })
    }

    /// The answer to it.
    pub(super) fn answered(&self, listener: Option<EarlyUdpListener>) {
        let mut state = self.0.lock().unwrap();
        let ports = state.ports;
        let is_as_asked = |it: &EarlyUdpListener| {
            it.secret.len() == udp::SECRET_LEN
                && it.token.len() == EarlyUdpListener::TOKEN_LEN
                && ports.is_some_and(|ports| is_requested_port(it.port, ports))
        };
        state.open = listener.filter(is_as_asked).map(|it| (it, Instant::now()));
    }

    /// For workers that want one of these `ports`: the listener, and our port that it lets in.
    /// Only once, as the secret is for only one client that has such a port
    /// (`udp::Client::new`).
    pub(super) fn take(&self, ports: (u16, u16)) -> Option<(EarlyUdpListener, Vec<UdpSocket>)> {
        let mut state = self.0.lock().unwrap();
        if state.ports != Some(ports) {
            return None;
        }
        let (open, since) = state.open.clone()?;
        let [own, _] = state.own.as_mut()?;
        let own = std::mem::take(own);
        let is_of_use = own.number.is_some() && since.elapsed() < LASTS;
        is_of_use.then_some((open, own.sockets))
    }

    /// Close our port for the files that leave before the workers do. None leave after this.
    pub(crate) fn no_more_files(&self) {
        let mut state = self.0.lock().unwrap();
        if let Some([_, own]) = &mut state.own {
            *own = OwnPort::default();
        }
    }
}

/// How files can leave with the first request.
pub(crate) struct WayAhead {
    address: SocketAddr,
    pub(crate) round_trip: Duration,
    listener: EarlyUdpListener,
}

/// The connection over which they do. Dropping it ends it, with all that is still on its way.
pub(crate) struct FilesAhead {
    writer: FrameWriter<crate::bwlimit::activity::ActivityIo<udp::Writer>>,
    written: std::sync::Arc<AtomicU64>,
    stream: udp::Stream,
    client: udp::Client,
    label: String,
}

impl FilesAhead {
    /// Send these. None are the last ones. An error says that nobody wants them any more, or
    /// that they do not get through.
    pub(crate) fn send(&mut self, files: Vec<FileAhead>) -> Result<()> {
        Ok(self.writer.write_owned(Request::FilesAhead(files))?)
    }

    /// Whether the server has answered anything that came this way.
    pub(crate) fn is_heard(&self) -> bool {
        self.client.is_answered()
    }

    /// Ends the connection, also while something is being sent.
    pub(crate) fn end(&self) -> impl FnOnce() + Send + 'static {
        let stream = self.stream.clone();
        move || stream.abort()
    }

    /// How much was written so far, and how much of that has arrived.
    pub(crate) fn traffic(&self) -> impl Fn() -> (u64, u64) + Send + 'static {
        let (stream, written) = (self.stream.clone(), self.written.clone());
        move || {
            let arrived = stream.report().counters.bytes_delivered;
            (written.load(Ordering::Relaxed), arrived)
        }
    }

    /// For `--stats`.
    pub(crate) fn stats(&self) -> TcpPairStats {
        TcpPairStats {
            label: self.label.clone(),
            local: DataSocket::Udp(self.stream.clone()).stats(),
            peer: None,
        }
    }
}

impl RemoteSpec {
    /// None if the copy has no listener yet, if the server is too near, if ssh has made its
    /// connection by itself, perhaps through another machine, or if something else was faster
    /// than UDP lately.
    pub(crate) fn way_ahead(&self) -> Option<WayAhead> {
        let (listener, ports) = {
            let state = self.early_udp.0.lock().unwrap();
            (state.open.clone()?.0, state.ports?)
        };
        let addresses = listener.addrs.iter().map(String::as_str);
        let known = Memory::of_server(&self.host, self.port, ports, addresses, listener.client);
        if known.going(Way::ToServer).was_slower() {
            return None;
        }
        #[cfg(debug_assertions)]
        if let Some(how) = crate::fsops::arriving::test_arrives() {
            // Its ssh is no real one. Nobody listens at port 9.
            let port = if how == "lost" { 9 } else { listener.port };
            let round_trip = std::env::var("SYQ_TEST_SSH_SETUP_MS").ok();
            let round_trip = round_trip.map_or(100, |it| it.parse().unwrap());
            return Some(WayAhead {
                address: (std::net::Ipv4Addr::LOCALHOST, port).into(),
                round_trip: Duration::from_millis(round_trip),
                listener,
            });
        }
        let (mut address, round_trip) = self.connections.watched.server()?;
        address.set_port(listener.port);
        (round_trip >= super::udp::shortest_round_trip()).then_some(WayAhead {
            address,
            round_trip,
            listener,
        })
    }

    /// Open the connection for about so many `bytes`. This waits for nothing.
    pub(crate) fn send_files_ahead(
        &self,
        way: WayAhead,
        bytes: u64,
        compress: bool,
    ) -> Result<FilesAhead> {
        let WayAhead {
            address,
            round_trip,
            listener,
        } = way;
        let client = udp::Client::new(
            udp::Route::untried(address, round_trip),
            &listener.secret,
            None,
            udp::Speeds::default(),
            || true,
            || (),
        )?;
        let own = {
            let mut state = self.early_udp.0.lock().unwrap();
            let [_, own] = state.own.as_mut().context("no port for it")?;
            std::mem::take(own)
        };
        let stream = client.connect_from(own.sockets, bytes)?;
        let (_, writer) = stream.clone().split();
        let written = Default::default();
        let writer = counted(writer, &written);
        let mut writer = FrameWriter::new(writer, compress).over(self.link.clone());
        writer.write_msg(&hello_request(
            compress,
            crate::output::debug(),
            listener.token,
            ConnectionRole::FilesAhead,
            None,
            None,
        ))?;
        Ok(FilesAhead {
            writer,
            written,
            stream,
            client,
            label: self.label(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener(port: u16) -> Option<EarlyUdpListener> {
        Some(EarlyUdpListener {
            port,
            secret: vec![7; udp::SECRET_LEN],
            token: vec![8; 16],
            addrs: Vec::new(),
            client: None,
        })
    }

    #[test]
    fn a_copy_asks_only_if_it_wants_to_and_gives_the_listener_to_one_client() {
        let early = Early::default();
        assert_eq!(early.ask(), None);
        early.answered(listener(47_600));
        assert!(early.take((47_600, 47_699)).is_none());

        let early = Early::default();
        early.want((47_600, 47_699));
        let asked = early.ask().unwrap();
        assert_eq!((asked.port_lo, asked.port_hi), (47_600, 47_699));
        assert_eq!(asked.client_ports.len(), 2);
        // The server has to be told the same again after the helper was installed.
        assert_eq!(early.ask(), Some(asked));
        // Nothing but what was asked for counts.
        for other in [None, listener(47_700)] {
            early.answered(other);
            assert!(early.take((47_600, 47_699)).is_none());
        }
        early.answered(listener(47_650));
        // Workers that want other ports ask for a listener of their own.
        assert!(early.take((47_600, 47_601)).is_none());
        let (taken, let_in) = early.take((47_600, 47_699)).unwrap();
        assert_eq!(Some(taken), listener(47_650));
        assert!(!let_in.is_empty());
        // A second client with a port that is let in would repeat packet numbers.
        assert!(early.take((47_600, 47_699)).is_none());

        // The server may have closed it since.
        let early = Early::default();
        early.want((47_600, 47_699));
        early.ask();
        early.answered(listener(47_650));
        early.0.lock().unwrap().open.as_mut().unwrap().1 -= LASTS;
        assert!(early.take((47_600, 47_699)).is_none());
    }
}
