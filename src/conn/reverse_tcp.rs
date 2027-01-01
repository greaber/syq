//! Reverse establishment for named copies. Concurrent callers accept sockets
//! and hand each one to the worker that requested its one-use proof.
use super::memory::{Memory, UdpMemory, Way};
use super::*;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use syq_proto::udp as datagrams;

pub(crate) struct ReverseTcp {
    listeners: Vec<TcpListener>,
    pending: Mutex<std::collections::HashMap<[u8; 32], std::sync::mpsc::SyncSender<TcpStream>>>,
    authenticating: Mutex<std::collections::VecDeque<PendingProof>>,
    grant: String,
    udp: Option<Arc<ReverseUdp>>,
}

type AcceptedUdp = (datagrams::Stream, datagrams::Reader, datagrams::Writer);

/// One encrypted listener per copy. Only a stream with the one-use proof
/// from an outstanding worker's SSH channel can answer that worker.
#[derive(Default)]
struct ReverseUdp {
    pending: Mutex<std::collections::HashMap<[u8; 32], std::sync::mpsc::SyncSender<AcceptedUdp>>>,
    reading: std::sync::atomic::AtomicUsize,
    held_back: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl ReverseUdp {
    fn listen(
        grant: &str,
        spec: &RemoteSpec,
        ports: (u16, u16),
        memory: &mut UdpMemory,
    ) -> Result<(Arc<Self>, u16)> {
        let offer = crate::destination::tcp::udp_offer(grant)?.context("UDP not approved")?;
        let ssh = crate::destination::tcp::ssh_peer(grant, &spec.host);
        *memory = ssh
            .map(|(client, here)| {
                let way = if offer.sending {
                    Way::ToServer
                } else {
                    Way::FromServer
                };
                let here = here.to_string();
                let addresses = std::iter::once(here.as_str());
                Memory::of_server(&spec.label(), None, ports, addresses, Some(client)).going(way)
            })
            .unwrap_or_default();
        anyhow::ensure!(!memory.was_slower(), "UDP was slower recently");
        let (port, listeners) = datagrams::bind(ports.0, ports.1, false)?;
        #[cfg(debug_assertions)]
        crate::server::protect_for_test(port);
        if let Some(((client, here), port)) = ssh.zip(offer.client_port) {
            let _ = datagrams::let_in(&listeners, (client, port).into(), Some(here));
        }
        let owner = Arc::new(Self::default());
        let pending = Arc::downgrade(&owner);
        let stopped = pending.clone();
        let coordinator = pending.clone();
        let grant = grant.to_owned();
        datagrams::serve_with_ssh_peer(
            listeners,
            &offer.secret,
            ssh.map(|(client, _)| client),
            Some(datagrams::Coordinator {
                give_up: Arc::new(move || {
                    crate::destination::tcp::receiving_answers(&grant, udp::HELLO_WAIT)
                }),
                held_back: Arc::new(move || {
                    if let Some(owner) = coordinator.upgrade() {
                        if let Some(compare) = owner.held_back.get() {
                            compare();
                        }
                    }
                }),
            }),
            move |stream| pending.upgrade().is_some_and(|owner| owner.receive(stream)),
            move || stopped.strong_count() == 0,
        )?;
        Ok((owner, port))
    }

    fn receive(self: Arc<Self>, stream: datagrams::Stream) -> bool {
        if self.reading.fetch_add(1, Ordering::Relaxed) >= crate::server::MAX_WORKER_CONNECTIONS {
            self.reading.fetch_sub(1, Ordering::Relaxed);
            return false;
        }
        let pending = Arc::downgrade(&self);
        stream.set_read_deadline(Some(Instant::now() + udp::HELLO_WAIT));
        let started = std::thread::Builder::new().spawn(move || {
            let (mut reader, writer) = stream.clone().split();
            let mut proof = [0; 32];
            let read = reader.read_exact(&mut proof);
            if let Some(owner) = pending.upgrade() {
                owner.reading.fetch_sub(1, Ordering::Relaxed);
                if read.is_ok() {
                    if let Some(send) = owner.pending.lock().unwrap().remove(&proof) {
                        let _ = send.send((stream, reader, writer));
                    }
                }
            }
        });
        if started.is_err() {
            self.reading.fetch_sub(1, Ordering::Relaxed);
        }
        started.is_ok()
    }

    fn accept(&self, grant: &str) -> Result<(AcceptedUdp, std::os::unix::net::UnixStream)> {
        let mut proof = [0; 32];
        getrandom::fill(&mut proof)?;
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        self.pending.lock().unwrap().insert(proof, send);
        let result =
            crate::destination::tcp::open_worker(grant, proof.to_vec(), true).and_then(|channel| {
                let accepted = receive
                    .recv_timeout(udp::HELLO_WAIT)
                    .context("waiting for the receiving machine's UDP worker")?;
                Ok((accepted, channel))
            });
        self.pending.lock().unwrap().remove(&proof);
        result
    }
}

impl RemoteSpec {
    pub(super) fn begin_reverse_tcp_setup(
        &self,
        ports: (u16, u16),
        congestion_control: Option<&str>,
        pacing: Option<TransportPacing>,
    ) -> Result<PendingTcpSetup> {
        let (port, listeners) = crate::server::bind_data_listeners(ports.0, ports.1, false)?;
        let mut effective = None;
        for listener in &listeners {
            effective = effective.or(configure_tcp_congestion(listener, congestion_control)?);
            listener.set_nonblocking(true)?;
        }
        let advertised = crate::server::return_tcp_addresses(&listeners);
        // In the loopback lab, simulate a blocked TCP port without asking
        // the receiving machine to probe outside the approved port range.
        let listeners = if udp::tcp_blocked() {
            drop(listeners);
            Vec::new()
        } else {
            listeners
        };
        let grant = self
            .restricted_grant
            .clone()
            .context("missing named route")?;
        let round_trip = self.diagnostics.lock().unwrap().route_round_trip;
        let wait = self.route_probe_wait(round_trip);
        let round_trip = round_trip.unwrap_or(wait);
        let mut memory = UdpMemory::default();
        let udp = (self.try_reverse_udp(round_trip) && congestion_control.is_none())
            .then(|| ReverseUdp::listen(&grant, self, ports, &mut memory).ok())
            .flatten();
        self.diagnostics.lock().unwrap().memory = memory.of_addresses().clone();
        let udp_probe = udp.as_ref().map(|(_, port)| (*port, round_trip));
        let slow_udp = memory.was_slower();
        let may_get_through = udp.is_some() && memory.may_get_through();
        let over_udp = Arc::new(AtomicBool::new(may_get_through));
        let found = over_udp.clone();
        let reverse = Arc::new(ReverseTcp {
            udp: udp.map(|(listener, ..)| listener),
            listeners,
            pending: Mutex::new(std::collections::HashMap::new()),
            authenticating: Mutex::new(std::collections::VecDeque::new()),
            grant: grant.clone(),
        });
        let congestion_control = congestion_control.map(str::to_owned);
        let requested = congestion_control.clone();
        let spec = self.clone();
        let probe = std::thread::Builder::new()
            .spawn(move || {
                let start = Instant::now();
                let result = crate::destination::tcp::probe(
                    &grant, port, ports, advertised, requested, wait, udp_probe,
                );
                spec.diagnostics.lock().unwrap().tcp_probe_time = Some((start, Instant::now()));
                // The receiver probed these addresses; it reports only
                // which answered.
                let result = result.and_then(|probed| {
                    let candidates = probed.candidates;
                    let tcp = candidates.iter().any(|c| c.selected);
                    let mut tried_udp = None;
                    let udp = if let Some(answer) = probed.udp {
                        let (udp_port, _) = udp_probe.context("unexpected receiving UDP probe")?;
                        if !tcp && matches!(answer, crate::destination::tcp::UdpAnswer::Unanswered)
                        {
                            tried_udp = Some(udp::Awaited::UnansweredThere);
                            None
                        } else {
                            let listener = spec.udp_listener_at(
                                udp_port,
                                ports,
                                Vec::new(),
                                Vec::new(),
                                round_trip,
                            );
                            Some(UdpRoute::reverse(listener, answer, tcp, memory)?)
                        }
                    } else if slow_udp && tcp {
                        let listener =
                            spec.udp_listener_at(port, ports, Vec::new(), Vec::new(), round_trip);
                        Some(UdpRoute::slower(listener))
                    } else {
                        None
                    };
                    Ok(ProbedRoutes {
                        candidates,
                        tested: Default::default(),
                        unanswered_after: None,
                        tried_udp,
                        slow_udp,
                        udp,
                    })
                });
                found.store(is_over_udp(&result), Ordering::Relaxed);
                result
            })
            .map_err(crate::resources::allocation_error)
            .context("start reverse TCP probe")?;
        Ok(PendingTcpSetup {
            pacing,
            reverse: Some(reverse),
            port,
            // Every worker gets a fresh key over SSH.
            key: None,
            token: Vec::new(),
            congestion_control,
            remote_congestion_control: effective,
            probe,
            memory: Default::default(),
            over_udp,
            usual_wait: wait,
            answers_by: std::time::Instant::now(),
            _lookup: None,
        })
    }

    pub(super) fn connect_reverse(
        &self,
        reverse: &ReverseTcp,
        info: &TcpInfo,
        wanted: Wanted,
    ) -> Result<Option<RemoteConn>> {
        if let Some(route) = info.udp.as_ref().filter(|route| route.works()) {
            if let Some(listener) = &reverse.udp {
                listener
                    .held_back
                    .get_or_init(|| route.reverse_comparison());
                let open = || {
                    let ((stream, reader, writer), channel) = listener.accept(&reverse.grant)?;
                    if info.pacing.as_ref().is_some_and(|p| !p.remote_sender) {
                        stream.send_once();
                    }
                    let transport = Transport {
                        data_socket: Some(DataSocket::Udp(stream)),
                        named_socket: Some(channel),
                        udp: Some(route.clone()),
                        ..Transport::new(
                            reader,
                            writer,
                            format!("{} (reverse udp)", self.label()),
                            info.pacing.clone(),
                        )
                    };
                    self.open(transport, wanted.compress, wanted.role.clone(), |conn| {
                        let conn = conn?;
                        conn.data_socket.as_ref().unwrap().end_handshake()?;
                        Ok(conn)
                    })
                };
                match open() {
                    Ok(conn) => return Ok(Some(conn)),
                    Err(error) if udp::fails_either_way(info, &error) => return Err(error),
                    Err(error) => route.connection_failed(&error),
                }
            }
        }
        if info.lacks_tcp() {
            return Ok(None);
        }
        self.connect_reverse_tcp(reverse, info, None, wanted.compress, wanted.role)
            .map(Some)
    }

    /// A worker over a TCP connection the receiving machine opened to this
    /// one. Its sends are paced as on a connection this machine opens.
    pub(super) fn connect_reverse_tcp(
        &self,
        reverse: &ReverseTcp,
        info: &TcpInfo,
        trial: Option<Arc<UdpRoute>>,
        compress: bool,
        role: ConnectionRole,
    ) -> Result<RemoteConn> {
        let (stream, channel, key) = reverse.accept()?;
        let pacing = info.pacing.as_ref();
        if let Some(udp) = &info.udp {
            udp.explain(&stream, &role);
        }
        set_up_data_connection(&stream)?;
        let label = format!("{} (reverse tcp {})", self.label(), stream.peer_addr()?);
        let transport = Transport {
            records: Some((Some(Cipher::new(&key, 0, 1)), Some(Cipher::new(&key, 0, 2)))),
            data_socket: Some(stream.try_clone()?.into()),
            udp: trial,
            named_socket: Some(channel),
            ..Transport::new(stream.try_clone()?, stream, label, pacing.cloned())
        };
        self.open(transport, compress, role, |conn| {
            let conn = conn?;
            conn.data_socket.as_ref().unwrap().end_handshake()?;
            Ok(conn)
        })
    }
}

impl ReverseTcp {
    /// Once the receiving machine has picked TCP, no worker will use the
    /// UDP listener. Drop it before sharing this setup with the workers.
    pub(super) fn finish(mut self: Arc<Self>, route: Option<&UdpRoute>, tcp: bool) -> Arc<Self> {
        let listener = Arc::get_mut(&mut self).expect("setup not yet shared");
        if !tcp {
            listener.listeners.clear();
        }
        if !route.is_some_and(UdpRoute::works) {
            listener.udp = None;
        }
        self
    }

    fn accept(&self) -> Result<(TcpStream, std::os::unix::net::UnixStream, Vec<u8>)> {
        let key = crate::tcp_records::random_bytes(crate::tcp_records::KEY_LEN);
        let mut proof = vec![0; 16];
        Cipher::new(&key, 0, 0).seal_in_place(&mut proof);
        let proof: [u8; 32] = proof.try_into().expect("fixed-size encrypted proof");
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        self.pending.lock().unwrap().insert(proof, send);
        let _pending = PendingWorker { owner: self, proof };
        let channel = crate::destination::tcp::open(&self.grant, key.clone())?;
        let deadline = Instant::now() + Duration::from_secs(10);
        // Probes and unauthenticated arrivals cannot become workers. The proof
        // uses its own nonce direction (0); file protocol directions remain 1/2.
        // A new key per open also makes late arrivals and captured proofs useless.
        loop {
            // Authenticate first: this also collects a socket another worker
            // delivered while holding the same lock.
            self.poll_authentication()?;
            if let Ok(stream) = receive.try_recv() {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .context("reverse TCP authentication deadline expired")?;
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(remaining))?;
                stream.set_write_timeout(Some(remaining))?;
                return Ok((stream, channel, key));
            }
            anyhow::ensure!(
                Instant::now() < deadline,
                "timed out accepting the receiving machine's TCP worker"
            );
            self.wait_for_arrivals();
        }
    }

    /// Wait for a new connection or more proof bytes. Another worker may
    /// authenticate this worker's socket and deliver it over its channel,
    /// which poll cannot see, so wait at most 5 ms before checking again.
    fn wait_for_arrivals(&self) {
        use std::os::fd::AsRawFd;
        let mut fds: Vec<_> = self.listeners.iter().map(|l| l.as_raw_fd()).collect();
        fds.extend(
            self.authenticating
                .lock()
                .unwrap()
                .iter()
                .map(|arrival| arrival.stream.as_raw_fd()),
        );
        crate::sys::wait_any_readable(&fds, Duration::from_millis(5));
    }

    fn poll_authentication(&self) -> Result<()> {
        // Shared by all accepting workers, so one worker finishing cannot drop
        // another worker's partially received proof. No read holds up acceptance.
        let mut arrivals = self.authenticating.lock().unwrap();
        for listener in &self.listeners {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(true)?;
                    // Evict the oldest arrival rather than letting idle sockets
                    // reserve every authentication slot until their deadlines.
                    if arrivals.len() == MAX_PENDING_PROOFS {
                        arrivals.pop_front();
                    }
                    arrivals.push_back(PendingProof {
                        stream,
                        proof: [0; 32],
                        offset: 0,
                        deadline: Instant::now() + Duration::from_secs(10),
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
        for _ in 0..arrivals.len() {
            let mut arrival = arrivals.pop_front().unwrap();
            if Instant::now() >= arrival.deadline {
                continue;
            }
            match arrival.stream.read(&mut arrival.proof[arrival.offset..]) {
                Ok(0) => continue,
                Ok(n) => arrival.offset += n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => continue,
            }
            if arrival.offset == arrival.proof.len() {
                // Taking the pending slot consumes this proof once. A caller
                // can deliver another caller's socket without knowing its key.
                if let Some(send) = self.pending.lock().unwrap().remove(&arrival.proof) {
                    let _ = send.send(arrival.stream);
                }
            } else {
                arrivals.push_back(arrival);
            }
        }
        Ok(())
    }
}

struct PendingWorker<'a> {
    owner: &'a ReverseTcp,
    proof: [u8; 32],
}

impl Drop for PendingWorker<'_> {
    fn drop(&mut self) {
        self.owner.pending.lock().unwrap().remove(&self.proof);
    }
}

// This bound applies to the whole listener, independently of worker count.
const MAX_PENDING_PROOFS: usize = 64;

struct PendingProof {
    stream: TcpStream,
    proof: [u8; 32],
    offset: usize,
    deadline: Instant,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_proofs_are_bounded_and_fragmented_proofs_complete() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let reverse = ReverseTcp {
            listeners: vec![listener],
            pending: Mutex::new(Default::default()),
            authenticating: Mutex::new(Default::default()),
            grant: String::new(),
            udp: None,
        };
        let mut idle = Vec::new();
        for _ in 0..MAX_PENDING_PROOFS + 1 {
            idle.push(TcpStream::connect(addr).unwrap());
            reverse.poll_authentication().unwrap();
            assert!(reverse.authenticating.lock().unwrap().len() <= MAX_PENDING_PROOFS);
        }
        assert_eq!(
            reverse.authenticating.lock().unwrap().len(),
            MAX_PENDING_PROOFS
        );

        let proof = [7; 32];
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        reverse.pending.lock().unwrap().insert(proof, send);
        let mut worker = TcpStream::connect(addr).unwrap();
        worker.set_nodelay(true).unwrap();
        worker.write_all(&proof[..16]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            reverse.poll_authentication().unwrap();
            if reverse
                .authenticating
                .lock()
                .unwrap()
                .iter()
                .any(|p| p.offset == 16)
            {
                break;
            }
            assert!(Instant::now() < deadline, "partial proof was not read");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(receive.try_recv().is_err());
        worker.write_all(&proof[16..]).unwrap();
        loop {
            reverse.poll_authentication().unwrap();
            if let Ok(stream) = receive.try_recv() {
                assert_eq!(stream.peer_addr().unwrap(), worker.local_addr().unwrap());
                break;
            }
            assert!(
                Instant::now() < deadline,
                "fragmented proof was not authenticated"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(reverse.pending.lock().unwrap().is_empty());
        // Expired idle sockets are removed even when no new connection arrives.
        for arrival in reverse.authenticating.lock().unwrap().iter_mut() {
            arrival.deadline = Instant::now();
        }
        reverse.poll_authentication().unwrap();
        assert!(reverse.authenticating.lock().unwrap().is_empty());
    }
}
