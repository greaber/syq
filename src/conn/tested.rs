//! The connections with which the route probes have found out that TCP gets
//! through. The first data connections use them, as opening others would take one
//! more round trip.

use super::*;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long one is as good as new. The server gives up those that do not say who
/// they are for ten seconds (`accept_data_connections`), and what is on the way
/// may forget them sooner.
const USABLE: Duration = Duration::from_secs(3);

#[derive(Default)]
pub(crate) struct Tested {
    /// At most one for each address that data goes to.
    kept: Mutex<Vec<One>>,
    /// All that accepted one, whatever has become of that.
    answered: Vec<std::net::IpAddr>,
}

/// A data connection that is open.
pub(super) struct Opened {
    pub(super) stream: TcpStream,
    /// Whether it is a tested one.
    pub(super) tested: bool,
    /// Which of the addresses it goes to.
    pub(super) turn: usize,
}

struct One {
    /// As in `TcpInfo::addrs`.
    address: String,
    socket: socket2::Socket,
    opened: Instant,
}

impl Tested {
    /// Of those that were `accepted` keep what leads to the `selected`
    /// candidates, for each of which there are the addresses it stands for.
    pub(super) fn keep<'a>(
        selected: impl Iterator<Item = (&'a TcpCandidate, &'a Vec<SocketAddr>)>,
        mut accepted: Vec<Accepted>,
    ) -> Self {
        let answered = accepted.iter().map(|one| one.address.ip()).collect();
        let kept = selected.filter_map(|(candidate, addresses)| {
            let mut places = addresses.iter().filter_map(|address| {
                let mut accepted = accepted.iter();
                accepted.position(|one| one.address == *address)
            });
            let place = places.next()?;
            let Accepted { socket, opened, .. } = accepted.swap_remove(place);
            Some(One {
                address: candidate.address.clone(),
                socket,
                opened,
            })
        });
        Self {
            kept: Mutex::new(kept.collect()),
            answered,
        }
    }

    /// None is kept, but these have accepted one some time ago.
    pub(super) fn answered(addresses: impl Iterator<Item = std::net::IpAddr>) -> Self {
        Self {
            kept: Default::default(),
            answered: addresses.collect(),
        }
    }

    /// Of the `addresses` of a name, put those first that are known to accept connections.
    pub(super) fn put_first(&self, addresses: &mut [SocketAddr]) {
        addresses.sort_by_key(|address| !self.answered.contains(&address.ip()));
    }

    /// Whether there is one to this address, which may be too old by now.
    pub(super) fn has(&self, address: &str) -> bool {
        let kept = self.kept.lock().unwrap();
        kept.iter().any(|one| one.address == address)
    }

    /// The one to this address, if it can still be used.
    pub(super) fn take(&self, address: &str) -> Option<TcpStream> {
        let mut kept = self.kept.lock().unwrap();
        let place = kept.iter().position(|one| one.address == address)?;
        let one = kept.swap_remove(place);
        drop(kept);
        usable(one.socket, one.opened)
    }

    /// Nothing goes over TCP.
    pub(super) fn clear(&self) {
        self.kept.lock().unwrap().clear();
    }
}

pub(super) fn usable(socket: socket2::Socket, opened: Instant) -> Option<TcpStream> {
    if opened.elapsed() >= USABLE {
        return None;
    }
    // It does not block yet. The server says nothing before it is asked, so
    // whatever there is to read is the end.
    let stream = TcpStream::from(socket);
    let waits = std::io::ErrorKind::WouldBlock;
    let is_open = matches!(stream.peek(&mut [0]), Err(error) if error.kind() == waits);
    (is_open && stream.set_nonblocking(false).is_ok()).then_some(stream)
}

/// A connection that a probe has opened.
pub(super) struct Accepted {
    pub(super) address: SocketAddr,
    pub(super) socket: socket2::Socket,
    pub(super) opened: Instant,
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::{mpsc, Arc};

    pub(in super::super) const WAIT: Duration = Duration::from_secs(20);

    /// What a server does with a connection.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(in super::super) enum Serves {
        /// It answers the Hello.
        Well,
        /// The same, but reads a request before that, and says `Ok` to it.
        Late,
        /// It says why it does not serve it.
        Refuses,
        /// It ends the connection before that, or once it has begun.
        NotAtAll,
        Badly,
        /// It says nothing, as when something on the way has forgotten it.
        Silently,
    }

    /// A server that takes a connection for each of `serves`. It says when it has
    /// taken one that it does not serve at all.
    pub(in super::super) fn server(
        serves: Vec<Serves>,
    ) -> (u16, mpsc::Receiver<()>, std::thread::JoinHandle<()>) {
        let (listener, port) = listener();
        let (ended, has_ended) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let mut silent = Vec::new();
            for serves in serves {
                let (mut socket, _) = listener.accept().unwrap();
                if matches!(serves, Serves::Silently) {
                    silent.push(socket);
                    continue;
                }
                if matches!(serves, Serves::NotAtAll) {
                    drop(socket);
                    let _ = ended.send(());
                    continue;
                }
                socket.set_read_timeout(Some(WAIT)).unwrap();
                socket.read_exact(&mut [0; 4]).unwrap();
                let mut rest = socket.try_clone().unwrap();
                let incoming = RecordReader::new(socket.try_clone().unwrap(), None);
                let mut reader = FrameReader::new(incoming);
                let hello: Request = reader.read_msg().unwrap();
                assert!(matches!(hello, Request::Hello { .. }));
                let mut writer = FrameWriter::new(RecordWriter::new(socket, None), false);
                if serves == Serves::Refuses {
                    writer.write_msg(&Response::Err("no room".into())).unwrap();
                    // As `end_after_refusal` does it.
                    rest.shutdown(std::net::Shutdown::Write).unwrap();
                    let _ = rest.read_to_end(&mut Vec::new());
                }
                if serves == Serves::Late {
                    let _: Request = reader.read_msg().unwrap();
                }
                if matches!(serves, Serves::Well | Serves::Late) {
                    let answer = Response::HelloOk {
                        descriptors: None,
                        platform: String::new(),
                        supports_confined_socket_nodes: false,
                        ssh_worker_ticket: None,
                        udp: None,
                    };
                    writer.write_msg(&answer).unwrap();
                }
                if serves == Serves::Late {
                    writer.write_msg(&Response::Ok).unwrap();
                }
            }
            // Nobody asks for more.
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err());
        });
        (port, has_ended, server)
    }

    fn candidate(address: &str) -> TcpCandidate {
        TcpCandidate {
            address: address.into(),
            speed_mbps: 0,
            source: DataAddressSource::RemoteInterface,
            reachable: None,
            selected: false,
            same_as_ssh_target: false,
        }
    }

    /// The data route to a server on this machine, as probes find it.
    pub(in super::super) fn found(port: u16) -> TcpInfo {
        let candidates = vec![candidate("127.0.0.1")];
        let probed =
            probe_candidates(candidates, port, WAIT, true, None, &Memory::default()).unwrap();
        TcpInfo {
            pacing: None,
            reverse: None,
            addrs: vec!["127.0.0.1".into()],
            port,
            key: None,
            token: Vec::new(),
            congestion_control: None,
            failed: false,
            failure: None,
            next: Default::default(),
            tested: Arc::new(probed.tested),
            udp: None,
        }
    }

    fn connect(info: &TcpInfo) -> RemoteConn {
        let spec = RemoteSpec::local_receiver(false);
        let conn = spec.connect_tcp(info, false, ConnectionRole::Control);
        conn.unwrap().unwrap()
    }

    #[test]
    fn the_first_data_connection_is_the_one_that_showed_the_way() {
        let (port, _, server) = server(vec![Serves::Well, Serves::Well]);
        let info = found(port);
        let _first = connect(&info);
        let _second = connect(&info);
        server.join().unwrap();
    }

    #[test]
    fn a_connection_that_the_server_gave_up_is_replaced() {
        for serves in [Serves::NotAtAll, Serves::Badly, Serves::Silently] {
            let (port, has_ended, server) = server(vec![serves, Serves::Well]);
            let info = found(port);
            if matches!(serves, Serves::NotAtAll) {
                has_ended.recv_timeout(WAIT).unwrap();
            }
            let _conn = connect(&info);
            server.join().unwrap();
        }
    }

    /// A server that has not noticed the connection yet.
    fn listener() -> (TcpListener, u16) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    #[test]
    fn a_connection_is_only_used_for_as_long_as_the_server_waits() {
        let (_listener, port) = listener();
        let info = found(port);
        assert!(info.tested.take("127.0.0.2").is_none());
        for one in &mut *info.tested.kept.lock().unwrap() {
            one.opened = Instant::now().checked_sub(USABLE).unwrap();
        }
        assert!(info.tested.take("127.0.0.1").is_none());
        assert!(info.tested.kept.lock().unwrap().is_empty());
        // The address is still as good as it was.
        let [other, here] = ["[::1]:1", "127.0.0.1:1"].map(|it| it.parse().unwrap());
        for mut addresses in [[other, here], [here, other]] {
            info.tested.put_first(&mut addresses);
            assert_eq!(addresses, [here, other]);
        }
    }

    /// What is asked of a connection as it opens can depend on that.
    #[test]
    fn none_is_kept_if_the_copy_chooses_the_congestion_control() {
        for congestion_control in [None, Some("reno".to_owned())] {
            let (_listener, port) = listener();
            let probed = probe_candidates(
                vec![candidate("127.0.0.1")],
                port,
                WAIT,
                true,
                None,
                &Memory::default(),
            );
            let spec = RemoteSpec::local_receiver(false);
            let kept = congestion_control.is_none();
            spec.finish_tcp_setup(PendingTcpSetup {
                pacing: None,
                reverse: None,
                port,
                key: None,
                token: Vec::new(),
                congestion_control,
                remote_congestion_control: None,
                probe: std::thread::spawn(move || probed),
                memory: Default::default(),
                over_udp: Default::default(),
                usual_wait: WAIT,
                answers_by: std::time::Instant::now(),
                _lookup: None,
            })
            .unwrap();
            let info = spec.tcp.lock().unwrap().clone().unwrap();
            assert_eq!(info.tested.take("127.0.0.1").is_some(), kept);
        }
    }

    /// The other address may not work.
    #[test]
    fn a_connection_that_was_given_up_is_replaced_at_the_same_address() {
        let (port, _, server) = server(vec![Serves::Badly, Serves::Well]);
        let mut info = found(port);
        // Nobody listens there.
        info.addrs.push("127.0.0.2".into());
        let conn = connect(&info);
        assert!(conn.label.contains("127.0.0.1"), "{}", conn.label);
        // That was one turn.
        assert_eq!(info.next.load(Ordering::Relaxed), 1);
        server.join().unwrap();
    }
}
