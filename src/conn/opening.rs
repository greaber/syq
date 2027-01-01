//! Data connections that are used before the server has said that they are open.
//!
//! The answer to a connection's Hello takes a round trip. A copy's worker does not
//! wait for it: what it asks for, or sends, follows the Hello at once. By then the
//! path is known to work, from the probes or an earlier copy. So that the server does not accept the
//! connection is rare, but it can happen, and then
//!
//! - whatever the worker does next with the connection fails, with what the server
//!   said if it said anything (`RemoteConn::read_hello`),
//! - the worker gives back the files that it has begun, as when a connection is
//!   lost later on, and
//! - the next connection goes another way, or the copy fails, as if the worker had
//!   waited (`Endpoint::failed_to_open`).
//!
//! What such a worker asked for can still be on its way to the server then. Reading
//! can be repeated. Of what a receiver would change, it does nothing any more once
//! others have named the connection to it (`given_up`).

use super::*;
use std::sync::Arc;
use std::time::Duration;

/// What becomes of a copy that has begun to use a data connection before the
/// server has answered its Hello, if no answer comes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unopened {
    Udp,
    /// To the address with this `turn`, and `tested` if it was opened to find out
    /// whether that can be reached.
    Tcp {
        turn: usize,
        tested: bool,
    },
}

/// How long a server may take to answer the Hello on a TCP connection that is in
/// use already.
pub(super) const UNANSWERED_FOR: Duration = Duration::from_secs(20);

/// A data connection to open.
#[derive(Clone)]
pub(super) struct Wanted {
    pub(super) compress: bool,
    pub(super) role: ConnectionRole,
    /// Whoever wants it deals with one that turns out not to work
    /// (`Conn::unopened`), and need not wait for the answer to its Hello.
    pub(super) unanswered: bool,
    /// Whose turn it is of the addresses for TCP, if it is not the next one's.
    pub(super) turn: Option<usize>,
}

/// Send the Hello of a worker's connection, whose answer is read before the next
/// reply.
pub(super) fn begin(
    mut conn: RemoteConn,
    compress: bool,
    token: Vec<u8>,
    role: ConnectionRole,
    unopened: Unopened,
) -> Result<RemoteConn> {
    conn.send_hello(compress, token, role)?;
    conn.deferred.pending.push_back(Deferred::Hello);
    conn.deferred.hello = Some(unopened);
    Ok(conn)
}

impl RemoteConn {
    /// Read the answer to the Hello if nobody has yet, which comes before any
    /// other. False if it has not arrived.
    pub(super) fn read_hello(&mut self, wait: bool) -> Result<bool> {
        if let Some(error) = self.deferred.refused.take() {
            return Err(error);
        }
        if !matches!(self.deferred.pending.front(), Some(Deferred::Hello)) {
            return Ok(true);
        }
        let answer = if wait {
            // The Hello was sent before any requests could be held. A later
            // write may have failed. Trying to flush it here would hide the
            // server's refusal or the timeout waiting for the Hello.
            self.wait_for_response()
        } else {
            match self.try_receive_next_response() {
                Ok(None) => return Ok(false),
                Ok(Some(answer)) => Ok(answer),
                Err(error) => Err(error),
            }
        };
        self.deferred.pending.pop_front();
        self.take_hello(answer.map(ReceivedResponse::into_inner), true)
            .inspect_err(|_| self.die())?;
        self.deferred.hello = None;
        Ok(true)
    }
}

/// Whether a worker may ask for files on a data connection of this kind before the
/// server has accepted it. Whatever is sent until then can reach somebody else,
/// who can read it if it is not encrypted. And what a bandwidth limit paces does
/// not count before that.
pub(super) fn may_be_unanswered(info: &TcpInfo) -> bool {
    info.key.is_some() && info.pacing.is_none()
}

impl RemoteSpec {
    /// A connection over TCP with this `error` was not what the server speaks, or
    /// the server cannot be reached any more. Data goes over SSH from now on.
    /// Returns the error if that would not help, or the copy is over.
    pub(super) fn tcp_failed(
        &self,
        info: &TcpInfo,
        error: anyhow::Error,
        setups: Option<&Arc<WorkerSetups>>,
    ) -> Result<()> {
        if is_tcp_congestion_error(&error)
            || is_worker_initialization_error(&error)
            || crate::resources::exhausted(&error)
        {
            return Err(error);
        }
        // The copy ended; this is no reason to stop using TCP.
        if setups.is_some_and(|setups| setups.cancelled()) {
            return Err(SetupCancelled.into());
        }
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_REQUIRE_TCP").is_some() {
            return Err(error).context("TCP data transport required by test");
        }
        let mut g = self.tcp.lock().unwrap();
        let mut warning = None;
        if let Some(i) = g.as_mut() {
            if !i.failed {
                i.failed = true;
                i.failure = Some(format!("{error:#}"));
                if !self.quiet || crate::output::debug() {
                    let congestion_note =
                        tcp_congestion_fallback_note(info.congestion_control.as_deref());
                    warning = Some(format!(
                        "syq: {}: data over ssh (TCP port {} stopped answering: {error:#}{congestion_note})",
                        self.label(),
                        info.port
                    ));
                }
            }
        }
        drop(g);
        if let Some(warning) = warning {
            crate::output::diagnostic!("{warning}");
        }
        Ok(())
    }
}

impl Endpoint {
    /// A connection for a worker that goes on if it turns out not to work
    /// (`Conn::unopened`).
    /// `turn` is as [`Self::failed_to_open`] said, if that was asked before.
    pub(crate) fn connect_worker(
        &self,
        compress: bool,
        role: ConnectionRole,
        first_worker: bool,
        turn: Option<usize>,
        setups: &Arc<WorkerSetups>,
    ) -> Result<Box<dyn Conn>> {
        let wanted = Wanted {
            compress,
            role,
            unanswered: true,
            turn,
        };
        self.connect_wanted(wanted, first_worker, Some(setups))
    }

    /// Prepare for the next connection after one that did not work, with this
    /// `error`. Returns the error if another one would not either, or else which
    /// address it should go to if it goes over TCP and that matters.
    pub(crate) fn failed_to_open(
        &self,
        unopened: Unopened,
        error: anyhow::Error,
        setups: &Arc<WorkerSetups>,
    ) -> Result<Option<usize>> {
        let info = match self {
            Endpoint::Remote(spec) => spec.tcp.lock().unwrap().clone().map(|info| (spec, info)),
            Endpoint::Local { .. } => None,
        };
        let Some((spec, info)) = info else {
            return Err(error);
        };
        match unopened {
            Unopened::Tcp { tested: false, .. } => {
                spec.tcp_failed(&info, error, Some(setups))?;
                Ok(None)
            }
            _ if udp::fails_either_way(&info, &error) => Err(error),
            // The next one is new. Another address may not work.
            Unopened::Tcp { turn, .. } => Ok(Some(turn)),
            Unopened::Udp => {
                let udp = info.udp.iter();
                udp.for_each(|udp| udp.opening_failed(&error));
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tested::tests::{found, server, Serves};
    use super::*;

    /// A connection to a server whose answer nobody has waited for, or the next
    /// one like that.
    fn begun(info: &TcpInfo) -> RemoteConn {
        begun_by(&RemoteSpec::local_receiver(false), info, false)
    }

    fn begun_by(spec: &RemoteSpec, info: &TcpInfo, compress: bool) -> RemoteConn {
        let role = ConnectionRole::SourceWorker {
            roots: Vec::new(),
            send_budget: None,
        };
        let wanted = Wanted {
            compress,
            role,
            unanswered: true,
            turn: None,
        };
        spec.connect_data(info, wanted).unwrap().unwrap()
    }

    fn configure(conn: &mut RemoteConn) -> Result<Option<Duration>> {
        conn.send_timing_ok(Request::ConfigureHashing(Default::default()), "configure")
    }

    #[test]
    fn requests_follow_the_hello_at_once() {
        let (port, _, server) = server(vec![Serves::Late]);
        let mut conn = begun(&found(port));
        assert!(conn.peer.is_none());
        assert!(matches!(
            conn.call(Request::ConfigureHashing(Default::default())),
            Ok(Response::Ok)
        ));
        assert!(conn.peer.is_some());
        server.join().unwrap();
        // That it ends later is something else.
        assert!(conn.recv().is_err());
        assert!(conn.is_dead() && conn.unopened().is_none());
    }

    /// A server that sends a read stream hears nothing else before its end.
    #[test]
    fn a_distant_server_hears_that_it_is_before_anything_is_asked() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let info = found(listener.local_addr().unwrap().port());
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.read_exact(&mut [0; 4]).unwrap();
            let mut reader = FrameReader::new(RecordReader::new(socket, None));
            [(); 4].map(|()| reader.read_msg::<Request>().unwrap())
        });
        let mut spec = RemoteSpec::local_receiver(false);
        spec.local_process = false;
        spec.link.set_far(true);
        let mut conn = begun_by(&spec, &info, true);
        for _ in 0..2 {
            configure(&mut conn).unwrap();
        }
        let heard = server.join().unwrap();
        assert!(matches!(
            heard,
            [
                Request::Hello { .. },
                Request::IsFar,
                Request::ConfigureHashing(_),
                Request::ConfigureHashing(_)
            ]
        ));
    }

    /// What it carried may still arrive there.
    #[test]
    fn a_receivers_connection_that_does_not_open_is_given_up_by_its_number() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let info = found(listener.local_addr().unwrap().port());
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.read_exact(&mut [0; 4]).unwrap();
            let mut reader = FrameReader::new(RecordReader::new(socket, None));
            reader.read_msg::<Request>().unwrap()
        });
        let spec = RemoteSpec::local_receiver(false);
        let role = ConnectionRole::DestinationWorker {
            destination: None,
            copy_sources: Vec::new(),
        };
        let wanted = Wanted {
            compress: false,
            role,
            unanswered: true,
            turn: None,
        };
        let mut conn = spec.connect_data(&info, wanted).unwrap().unwrap();
        let Request::Hello {
            number: Some(number),
            ..
        } = server.join().unwrap()
        else {
            panic!("it has no number");
        };
        let mut other = given_up::Membership::new(&spec.given_up);
        assert!(other.news().is_none());
        assert!(conn.recv().is_err());
        assert!(conn.unopened().is_some());
        let news = other.news();
        assert!(
            matches!(&news, Some(Request::GaveUp(numbers)) if *numbers == [number]),
            "{news:?}"
        );
    }

    #[test]
    fn encrypted_tcp_workers_pad_their_opening_records() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut info = found(listener.local_addr().unwrap().port());
        info.key = Some(vec![5; crate::tcp_records::KEY_LEN]);
        let _conn = begun(&info);
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        peer.read_exact(&mut [0; 4]).unwrap(); // Connection ID.
        for record in ["build preamble", "Hello"] {
            let mut header = [0; 4];
            peer.read_exact(&mut header).unwrap();
            let header = u32::from_le_bytes(header);
            assert_ne!(header & (1 << 31), 0, "{record} was not padded");
            let size = (header & !(1 << 31)) as usize;
            assert!((32..=1040).contains(&size) && size.is_multiple_of(16));
            peer.read_exact(&mut vec![0; size]).unwrap();
        }
    }

    #[test]
    fn nothing_is_asked_for_in_plain_text_before_that() {
        let (port, _, server) = server(vec![Serves::NotAtAll]);
        let mut info = found(port);
        assert!(!may_be_unanswered(&info));
        info.key = Some(vec![0; crate::tcp_records::KEY_LEN]);
        assert!(may_be_unanswered(&info));
        server.join().unwrap();
    }

    /// A server that has stopped reads nothing, so there is an end to what can be on
    /// its way there.
    #[test]
    fn requests_that_wait_for_room_end_when_there_is_no_answer_in_time() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let started = std::time::Instant::now();
        let mut conn = begun(&found(listener.local_addr().unwrap().port()));
        let (stopped, _) = listener.accept().unwrap();
        // What it still sends does not give it more time.
        let slow = std::thread::spawn(move || {
            std::thread::sleep(udp::HELLO_WAIT * 3 / 4);
            let output = RecordWriter::new(&stopped, None);
            let _ = FrameWriter::new(output, false).write_preamble();
            stopped
        });
        let request = || Request::StatMany {
            paths: vec![vec![b'x'; 1000]; 1000],
            sources: None,
            follow: false,
        };
        let in_time = || started.elapsed() < udp::HELLO_WAIT * 7 / 4;
        let error = loop {
            if let Err(error) = conn.send(request()) {
                break error;
            }
            assert!(in_time());
        };
        assert!(in_time(), "{:?}", started.elapsed());
        let reason = format!("{error:#}");
        assert!(reason.contains("too long to answer"), "{reason}");
        assert!(conn.unopened().is_some());
        slow.join().unwrap();
    }

    #[test]
    fn a_failed_write_after_hello_still_hears_the_answer() {
        struct Failed;
        impl Write for Failed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("cannot write configuration"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                panic!("nothing to flush")
            }
        }

        for serves in [Serves::Refuses, Serves::Well] {
            let (port, _, server) = server(vec![serves]);
            let mut conn = begun(&found(port));
            // The Hello has already gone out. Fail only the next request.
            conn.w = FrameWriter::with_preamble_written(Box::new(Failed), false);
            let error = configure(&mut conn).unwrap_err();
            let refused = serves == Serves::Refuses;
            assert!(conn.is_dead());
            assert_eq!(conn.unopened().is_some(), refused);
            assert_eq!(is_worker_initialization_error(&error), refused);
            let reason = if refused {
                "no room"
            } else {
                "cannot write configuration"
            };
            assert!(format!("{error:#}").contains(reason), "{error:#}");
            drop(conn);
            server.join().unwrap();
        }
    }

    #[test]
    fn a_connection_that_is_open_has_no_time_limit() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut conn = begun(&found(listener.local_addr().unwrap().port()));
        let (mut idle, _) = listener.accept().unwrap();
        let server = std::thread::spawn(move || {
            idle.read_exact(&mut [0; 4]).unwrap();
            let mut output = FrameWriter::new(RecordWriter::new(&idle, None), false);
            output.write_msg(&super::super::tests::hello_ok()).unwrap();
            std::thread::sleep(udp::HELLO_WAIT * 5 / 4);
            output.write_msg(&Response::Ok).unwrap();
        });
        let answer = conn.call(Request::ConfigureHashing(Default::default()));
        assert!(matches!(answer, Ok(Response::Ok)), "{answer:?}");
        server.join().unwrap();
    }

    /// However the worker finds out, and as often as it asks.
    #[test]
    fn a_connection_that_does_not_open_says_why() {
        for serves in [Serves::Refuses, Serves::Badly] {
            for looks_first in [false, true] {
                let (port, _, server) = server(vec![serves]);
                let mut conn = begun(&found(port));
                assert!(conn.unopened().is_none());
                let configured = configure(&mut conn);
                server.join().unwrap();
                let error = if let Err(error) = configured {
                    error
                } else if looks_first {
                    while !conn.is_dead() {
                        assert!(conn.take_timed_round_trip().is_none());
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    let (_, reason) = conn.unopened().unwrap();
                    reason.unwrap()
                } else {
                    conn.recv().unwrap_err()
                };
                let refused = serves == Serves::Refuses;
                assert_eq!(is_worker_initialization_error(&error), refused);
                assert_eq!(format!("{error:#}").contains("no room"), refused);
                let tested = Unopened::Tcp {
                    turn: 0,
                    tested: true,
                };
                assert_eq!(conn.unopened().unwrap().0, tested);
                assert!(conn.recv().is_err());
            }
        }
    }

    #[test]
    fn the_next_connection_goes_another_way_only_if_that_can_help() {
        let (port, _, server) = server(vec![Serves::Badly, Serves::Badly]);
        let info = found(port);
        let spec = RemoteSpec::local_receiver(false);
        *spec.tcp.lock().unwrap() = Some(info.clone());
        let endpoint = Endpoint::Remote(spec.clone());
        let setups = Arc::new(WorkerSetups::default());
        let gave_up_tcp = || spec.tcp.lock().unwrap().as_ref().unwrap().failed;
        // The tested one can have been idle for too long. The next goes there too.
        for tested in [true, false] {
            let mut conn = begun(&info);
            let error = conn.recv().unwrap_err();
            let (unopened, _) = conn.unopened().unwrap();
            assert_eq!(unopened, Unopened::Tcp { turn: 0, tested });
            assert!(!gave_up_tcp());
            let turn = endpoint.failed_to_open(unopened, error, &setups).unwrap();
            assert_eq!(gave_up_tcp(), !tested);
            assert_eq!(turn, tested.then_some(0));
        }
        server.join().unwrap();
        // What the server refuses it would refuse on any connection.
        let refused = || WorkerInitializationError("no room".into()).into();
        let over_tcp = [true, false].map(|tested| Unopened::Tcp { turn: 0, tested });
        for unopened in [Unopened::Udp].into_iter().chain(over_tcp) {
            let error = endpoint.failed_to_open(unopened, refused(), &setups);
            assert!(is_worker_initialization_error(&error.unwrap_err()));
        }
    }
}
