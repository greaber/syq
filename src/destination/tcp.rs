//! TCP and UDP workers dialed by the receiving laptop. SSH carries setup and retains
//! each worker's cancellation channel, but carries no worker file data.
use super::*;
use crate::conn::{TcpCandidate, TcpInfo};
use std::net::Shutdown;
use syq_proto::udp;

type SshAddresses = (std::net::IpAddr, std::net::IpAddr);

pub(super) fn record_peer(
    directory: &Path,
    name: &str,
    registration: &Registration,
) -> Result<(PathBuf, (u64, u64))> {
    let ssh = crate::server::interfaces::ssh_addresses().context("no SSH addresses")?;
    let binding = ssh_auth::registration_binding(registration)?;
    // Replace even a crashed registration's record on the next login.
    let path = directory.join(format!("{name}.udp"));
    crate::state_file::write_atomic(
        &path,
        &serde_json::to_vec(&(binding, ssh))?,
        0o600,
        crate::state_file::Publish::Replace,
        crate::state_file::Durability::RenameOnly,
    )?;
    let meta = fs::symlink_metadata(&path)?;
    Ok((path, (meta.dev(), meta.ino())))
}

pub(crate) fn ssh_peer(grant: &str, host: &str) -> Option<SshAddresses> {
    let name = host.strip_prefix('@')?;
    validate_name(name).ok()?;
    let registration = decode_route(grant).ok()?.registration;
    let path = existing_registry()?.join(format!("{name}.udp"));
    let bytes =
        crate::delegation::read_private_regular(&path, "receiving SSH addresses", 256).ok()?;
    let (binding, addresses): (String, SshAddresses) = serde_json::from_slice(&bytes).ok()?;
    (binding == ssh_auth::registration_binding(&registration).ok()?).then_some(addresses)
}

/// Sent back over the already authenticated approval channel. The laptop
/// chooses the secret, so two requests cannot make it reuse a UDP key.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct UdpOffer {
    pub(crate) secret: [u8; udp::SECRET_LEN],
    pub(crate) client_port: Option<u16>,
    pub(crate) sending: bool,
}

impl std::fmt::Debug for UdpOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpOffer").finish_non_exhaustive()
    }
}

pub(super) struct UdpProbe {
    pub(super) offer: UdpOffer,
    sockets: Vec<std::net::UdpSocket>,
}

impl UdpProbe {
    pub(super) fn new(sending: bool) -> Self {
        let (client_port, sockets) = udp::bind(0, 0, false)
            .map(|(port, sockets)| (Some(port), sockets))
            .unwrap_or_default();
        let mut secret = [0; udp::SECRET_LEN];
        getrandom::fill(&mut secret).expect("system random source");
        Self {
            offer: UdpOffer {
                secret,
                client_port,
                sending,
            },
            sockets,
        }
    }
}

pub(crate) fn udp_offer(grant: &str) -> Result<Option<UdpOffer>> {
    Ok(decode_route(grant)?.udp)
}

/// Check the actual return connection, including when it goes through a
/// jump host. A missing direct SSH address says nothing about reachability.
pub(crate) fn receiving_answers(grant: &str, wait: Duration) -> bool {
    let Ok(route) = decode_route(grant) else {
        return false;
    };
    matches!(
        exchange(&route.registration, Message::Ping, wait, None),
        Ok((_, Reply::Ready))
    )
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum UdpAnswer {
    Selected(udp::Route),
    Near(udp::Route),
    Unanswered,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Probed {
    pub(crate) candidates: Vec<TcpCandidate>,
    pub(crate) udp: Option<UdpAnswer>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct ProbeRequest {
    token: String,
    port: u16,
    ports: (u16, u16),
    advertised: Vec<(String, u32)>,
    congestion_control: Option<String>,
    /// How long the receiving machine waits for an address to answer, from
    /// the coordinator's measured round trip.
    wait_ms: u64,
    udp: Option<(u16, Duration)>,
    #[cfg(debug_assertions)]
    #[serde(default)]
    force_udp: Option<bool>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct OpenRequest {
    token: String,
    key: Vec<u8>,
    udp: bool,
}

pub(crate) fn probe(
    grant: &str,
    port: u16,
    ports: (u16, u16),
    advertised: Vec<(String, u32)>,
    congestion_control: Option<String>,
    wait: Duration,
    udp: Option<(u16, Duration)>,
) -> Result<Probed> {
    let route = decode_route(grant)?;
    let (_, reply) = exchange(
        &route.registration,
        Message::TcpProbe(ProbeRequest {
            token: route.token,
            port,
            ports,
            advertised,
            congestion_control,
            wait_ms: wait.as_millis() as u64,
            udp,
            #[cfg(debug_assertions)]
            force_udp: std::env::var_os("SYQ_TEST_UDP").map(|how| how != "impatient"),
        }),
        START_TIMEOUT,
        None,
    )?;
    match reply {
        Reply::TcpProbed(candidates) => Ok(candidates),
        Reply::TcpCongestionRejected(error) => Err(crate::conn::TcpCongestionError(error).into()),
        _ => bail!("unexpected reverse TCP probe response"),
    }
}

pub(crate) fn open(grant: &str, key: Vec<u8>) -> Result<UnixStream> {
    open_worker(grant, key, false)
}

pub(crate) fn open_worker(grant: &str, key: Vec<u8>, udp: bool) -> Result<UnixStream> {
    let route = decode_route(grant)?;
    let (stream, reply) = exchange(
        &route.registration,
        Message::TcpOpen(OpenRequest {
            token: route.token,
            key,
            udp,
        }),
        START_TIMEOUT,
        None,
    )?;
    match reply {
        Reply::Ready => Ok(stream),
        Reply::TcpCongestionRejected(error) => Err(crate::conn::TcpCongestionError(error).into()),
        _ => bail!("unexpected reverse TCP worker response"),
    }
}

impl Receiver {
    pub(super) fn probe_tcp(&self, request: ProbeRequest, mut stream: TrackedStream) -> Result<()> {
        let authority = {
            let sessions = self.sessions.lock().unwrap();
            let session = sessions
                .get(&request.token)
                .context("unknown transfer authorization")?;
            if !session.opened {
                bail!("transfer control channel has not opened");
            }
            session.authority.clone()
        };
        if !crate::conn::is_requested_port(request.port, request.ports) {
            bail!("reverse TCP port is outside the approved range");
        }
        if let Some((port, _)) = request.udp {
            anyhow::ensure!(
                authority.allows_udp() && crate::conn::is_requested_port(port, request.ports),
                "reverse UDP listener was not approved"
            );
        }
        // Reuse the approved transport constraints and one-listener allowance.
        match &authority {
            crate::restricted::Checker::Destination(authority) => authority
                .authorize(
                    &mut crate::proto::Request::TcpListen {
                        send_rate: None,
                        key: Some(vec![0; crate::tcp_records::KEY_LEN]),
                        token: vec![0; 16],
                        port_lo: request.ports.0,
                        port_hi: request.ports.1,
                        congestion_control: request.congestion_control.clone(),
                    },
                    true,
                )
                .map(drop)?,
            crate::restricted::Checker::Source { authority, .. } => {
                authority.authorize_reverse_tcp(request.ports, &request.congestion_control)?
            }
        }
        // The coordinator measured the round trip between the two machines.
        let wait = Duration::from_millis(request.wait_ms)
            .clamp(crate::conn::TCP_PROBE_FLOOR, crate::conn::TCP_PROBE_CEILING);
        // The TCP check above consumes the one probe allowance for both
        // transports. Each sees exactly the same filtered server addresses.
        let probe = self
            .sessions
            .lock()
            .unwrap()
            .get_mut(&request.token)
            .context("transfer ended during setup")?
            .udp
            .take();
        let udp = request.udp.zip(probe).map(|((port, round_trip), probe)| {
            authority.reverse_udp_started();
            let listener = self.tcp_peer.udp_listener_at(
                port,
                request.ports,
                probe.offer.secret.to_vec(),
                probe.sockets,
                round_trip.min(crate::conn::TCP_PROBE_CEILING),
            );
            #[cfg(debug_assertions)]
            if let Some(wait_for_answer) = request.force_udp {
                return listener.for_test(wait_for_answer);
            }
            listener
        });
        let probed =
            self.tcp_peer
                .probe_tcp_addresses(request.advertised, request.port, wait, udp)?;
        let selected = crate::conn::select_tcp_candidates(probed.candidates);
        let (udp, answer) = match probed.udp {
            Some(route) => route.reverse_client(),
            None if probed.tried_udp.is_some_and(|probe| !probe.is_answered()) => {
                (None, Some(UdpAnswer::Unanswered))
            }
            None => (None, None),
        };
        let addrs = selected
            .iter()
            .filter(|c| c.selected)
            .map(|c| c.address.clone())
            .collect::<Vec<_>>();
        let reply = Reply::TcpProbed(Probed {
            candidates: selected,
            udp: answer,
        });
        if addrs.is_empty() && udp.is_none() {
            // Nothing reached: say so as an ordinary result, so that the
            // coordinator reports the fallback as it does for any route.
            return write_message(&mut stream, &reply);
        }
        let info = TcpInfo {
            pacing: None,
            reverse: None,
            addrs,
            port: request.port,
            key: None,
            token: Vec::new(),
            congestion_control: request.congestion_control,
            failed: false,
            failure: None,
            next: Default::default(),
            tested: Default::default(),
            udp,
        };
        let mut sessions = self.sessions.lock().unwrap();
        let session = sessions
            .get_mut(&request.token)
            .context("transfer ended during TCP setup")?;
        if !authority.is_open() {
            bail!("transfer control channel closed");
        }
        session.tcp = Some(info);
        drop(sessions);
        write_message(&mut stream, &reply)
    }

    pub(super) fn open_tcp(&self, request: OpenRequest, mut channel: TrackedStream) -> Result<()> {
        if request.key.len() != crate::tcp_records::KEY_LEN {
            bail!("invalid reverse TCP key");
        }
        let (authority, info, _tracked) = {
            let sessions = self.sessions.lock().unwrap();
            let session = sessions
                .get(&request.token)
                .context("unknown transfer authorization")?;
            if !session.opened {
                bail!("transfer control channel has not opened");
            }
            let info = session
                .tcp
                .as_ref()
                .context("reverse TCP was not set up")?
                .clone();
            let tracked = session.channels.track(channel.try_clone()?)?;
            (session.authority.clone(), info, tracked)
        };
        // A retiring worker may still hold the slot. Never wait with the
        // sessions locked, as revocation needs them too.
        let _permit = authority.permit(false)?;
        if request.udp {
            let client = info.udp.as_ref().context("reverse UDP was not set up")?;
            let stream = client.dial_reverse()?;
            write_message(&mut channel, &Reply::Ready)?;
            return watch_worker(
                &channel,
                crate::conn::DataSocket::Udp(stream.clone()),
                |lifetime| crate::server::run_named_udp(stream, lifetime, &request.key, authority),
            );
        }
        let mut socket = match info.connect_socket() {
            Ok(socket) => socket,
            Err(error) if crate::conn::is_tcp_congestion_error(&error) => {
                return write_message(
                    &mut channel,
                    &Reply::TcpCongestionRejected(format!("{error:#}")),
                );
            }
            Err(error) => return Err(error),
        };
        crate::conn::set_up_data_connection(&socket)?;
        socket.set_read_timeout(Some(Duration::from_secs(10)))?;
        socket.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut proof = vec![0; 16];
        crate::tcp_records::Cipher::new(&request.key, 0, 0).seal_in_place(&mut proof);
        socket.write_all(&proof)?;
        write_message(&mut channel, &Reply::Ready)?;
        watch_worker(&channel, socket.try_clone()?.into(), |lifetime| {
            crate::server::run_named_tcp(socket, lifetime, &request.key, authority)
        })
    }
}

fn watch_worker(
    channel: &TrackedStream,
    watch_socket: crate::conn::DataSocket,
    serve: impl FnOnce(UnixStream) -> Result<()>,
) -> Result<()> {
    let lifetime = channel.try_clone()?;
    lifetime.set_read_timeout(None)?;
    lifetime.set_write_timeout(None)?;
    let mut watch_channel = channel.try_clone()?;
    let serve_channel = lifetime.try_clone()?;
    let watcher = std::thread::spawn(move || {
        let _ = watch_channel.read(&mut [0]);
        watch_socket.shutdown();
    });
    let result = serve(serve_channel);
    let _ = lifetime.shutdown(Shutdown::Both);
    let _ = watcher.join();
    result
}
