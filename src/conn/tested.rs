//! The connections with which the route probes have found out that TCP gets
//! through. The first data connections use them, as opening others would take one
//! more round trip.

use super::*;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long one is as good as new. The server gives up those that do not say who
/// they are for ten seconds (`accept_data_connections`).
const USABLE: Duration = Duration::from_secs(5);

/// At most one for each address that data goes to.
#[derive(Default)]
pub(crate) struct Tested(Mutex<Vec<One>>);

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
        Self(Mutex::new(kept.collect()))
    }

    /// The one to this address, if it can still be used.
    pub(super) fn take(&self, address: &str) -> Option<TcpStream> {
        let mut kept = self.0.lock().unwrap();
        let place = kept.iter().position(|one| one.address == address)?;
        let one = kept.swap_remove(place);
        drop(kept);
        if one.opened.elapsed() >= USABLE {
            return None;
        }
        // It does not block yet. The server says nothing before it is asked, so
        // whatever there is to read is the end.
        let stream = TcpStream::from(one.socket);
        let waits = std::io::ErrorKind::WouldBlock;
        let is_open = matches!(stream.peek(&mut [0]), Err(error) if error.kind() == waits);
        (is_open && stream.set_nonblocking(false).is_ok()).then_some(stream)
    }

    /// Nothing goes over TCP.
    pub(super) fn clear(&self) {
        self.0.lock().unwrap().clear();
    }
}

/// A connection that a probe has opened.
pub(super) struct Accepted {
    pub(super) address: SocketAddr,
    pub(super) socket: socket2::Socket,
    pub(super) opened: Instant,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::{mpsc, Arc};

    const WAIT: Duration = Duration::from_secs(20);

    /// What a server does with a connection.
    #[derive(Clone, Copy, Debug)]
    enum Serves {
        /// It answers the Hello.
        Well,
        /// It ends the connection before that, or once it has begun.
        NotAtAll,
        Badly,
    }

    /// A server that takes a connection for each of `serves`. It says when it has
    /// taken one that it does not serve at all.
    fn server(serves: Vec<Serves>) -> (u16, mpsc::Receiver<()>, std::thread::JoinHandle<()>) {
        let (listener, port) = listener();
        let (ended, has_ended) = mpsc::channel();
        let server = std::thread::spawn(move || {
            for serves in serves {
                let (mut socket, _) = listener.accept().unwrap();
                if matches!(serves, Serves::NotAtAll) {
                    drop(socket);
                    let _ = ended.send(());
                    continue;
                }
                socket.set_read_timeout(Some(WAIT)).unwrap();
                socket.read_exact(&mut [0; 4]).unwrap();
                let incoming = RecordReader::new(socket.try_clone().unwrap(), None);
                let hello: Request = FrameReader::new(incoming).read_msg().unwrap();
                assert!(matches!(hello, Request::Hello { .. }));
                if matches!(serves, Serves::Well) {
                    let mut writer = FrameWriter::new(RecordWriter::new(socket, None), false);
                    let answer = Response::HelloOk {
                        descriptors: None,
                        platform: String::new(),
                        supports_confined_socket_nodes: false,
                        ssh_worker_ticket: None,
                        number: None,
                    };
                    writer.write_msg(&answer).unwrap();
                }
            }
            // Nobody asks for more.
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err());
        });
        (port, has_ended, server)
    }

    /// The data route to a server on this machine, as probes find it.
    fn found(port: u16) -> TcpInfo {
        let candidate = TcpCandidate {
            address: "127.0.0.1".into(),
            speed_mbps: 0,
            source: DataAddressSource::RemoteInterface,
            reachable: None,
            selected: false,
            same_as_ssh_target: false,
        };
        let probed = probe_candidates(vec![candidate], port, WAIT, true, None).unwrap();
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
        for serves in [Serves::NotAtAll, Serves::Badly] {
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
        for one in &mut *info.tested.0.lock().unwrap() {
            one.opened = Instant::now().checked_sub(USABLE).unwrap();
        }
        assert!(info.tested.take("127.0.0.1").is_none());
        assert!(info.tested.0.lock().unwrap().is_empty());
    }

    /// Settings of the copy hold for it as well.
    #[cfg(target_os = "linux")]
    #[test]
    fn it_gets_the_congestion_control_that_was_asked_for() {
        let (_listener, port) = listener();
        let mut info = found(port);
        info.congestion_control = Some("syq_missing_cc".into());
        let error = info.connect_socket_or(true).unwrap_err();
        assert!(is_tcp_congestion_error(&error), "{error:#}");
        assert!(info.tested.0.lock().unwrap().is_empty());
        let mut info = found(port);
        info.congestion_control = Some("reno".into());
        let (stream, tested) = info.connect_socket_or(true).unwrap();
        assert!(tested);
        assert_eq!(tcp_congestion_control(&stream).unwrap(), "reno");
    }
}
