//! Data connections over UDP (`syq_proto::udp`).

use super::*;
use syq_proto::udp;

/// A UDP port for data connections, which nobody is served on yet.
pub(super) struct Bound {
    pub(super) port: u16,
    listeners: Vec<std::net::UdpSocket>,
}

impl Bound {
    /// The first of `ports` that is free, which is the TCP listener's own number unless
    /// another program has it.
    pub(super) fn new(ports: (u16, u16), loopback_only: bool) -> Result<Self> {
        #[cfg(debug_assertions)]
        let loopback_only =
            loopback_only || std::env::var_os("SYQ_TEST_TCP_LOOPBACK_ONLY").is_some();
        let (port, listeners) = udp::bind(ports.0, ports.1, loopback_only)
            .with_context(|| format!("no free UDP port in {}-{}", ports.0, ports.1))?;
        #[cfg(debug_assertions)]
        protect_for_test(port);
        Ok(Self { port, listeners })
    }

    /// Listen until the session ends.
    ///
    /// Many servers are behind a firewall that lets in little more than SSH. But it
    /// lets in what answers something that this machine has sent. So this sends
    /// something to the client first, at its `client_ports` and the address that its
    /// SSH connection comes from.
    pub(super) fn listen(
        self,
        (secret, token): (&[u8], Vec<u8>),
        client_ports: &[u16],
        debug: bool,
        pacing: Option<Arc<crate::bwlimit::transport::Budget>>,
        (checker, descriptor_session): (Option<Checker>, DescriptorSessionSlot),
        arriving: Option<Arc<crate::fsops::arriving::Arriving>>,
    ) -> Result<()> {
        if secret.len() != udp::SECRET_LEN {
            bail!("invalid UDP secret");
        }
        let ssh = super::interfaces::ssh_addresses();
        if let Some((client, here)) = ssh {
            for client_port in client_ports {
                // Without a firewall in the way, nothing depends on this.
                let _ = udp::let_in(&self.listeners, (client, *client_port).into(), Some(here));
            }
        }
        let live = Arc::new(AtomicU32::new(0));
        let control = descriptor_session.clone();
        let rules = checker.clone();
        let ended =
            move || control.is_closed() || rules.as_ref().is_some_and(|rules| !rules.udp_is_open());
        let accept = move |stream: udp::Stream| {
            // Only a peer that knows the secret gets this far.
            if live.fetch_add(1, Relaxed) >= MAX_LIVE_TCP_CONNECTIONS {
                live.fetch_sub(1, Relaxed);
                return false;
            }
            let (token, session, pacing) =
                (token.clone(), descriptor_session.clone(), pacing.clone());
            let (checker, arriving) = (checker.clone(), arriving.clone());
            if let Some(arriving) = &arriving {
                arriving.open();
            }
            let served = live.clone();
            let started = std::thread::Builder::new().spawn(move || {
                let served_as = (checker, arriving);
                if let Err(error) = serve_connection(stream, token, session, pacing, served_as) {
                    if debug {
                        crate::output::diagnostic!("syq server (udp): {error:#}");
                    }
                }
                served.fetch_sub(1, Relaxed);
            });
            if started.is_err() {
                live.fetch_sub(1, Relaxed);
            }
            started.is_ok()
        };
        udp::serve_with_ssh_peer(
            self.listeners,
            secret,
            ssh.map(|(client, _)| client),
            None,
            accept,
            ended,
        )
        .context("start the UDP listener")
    }
}

/// Open a listener that a Hello asked for, which can bring files that are `arriving`. The answer
/// tells the client where that is, and also the secret, as others may see the Hello. If it
/// fails, the client asks again when it needs one, and hears why.
pub(super) fn listen_early(
    asked: crate::proto::EarlyUdp,
    loopback_only: bool,
    debug: bool,
    descriptor_session: DescriptorSessionSlot,
    arriving: Arc<crate::fsops::arriving::Arriving>,
) -> Result<crate::proto::EarlyUdpListener> {
    #[cfg(debug_assertions)]
    anyhow::ensure!(
        std::env::var_os("SYQ_TEST_NO_EARLY_UDP").is_none(),
        "no UDP in this test"
    );
    let bound = Bound::new((asked.port_lo, asked.port_hi), loopback_only)?;
    let random = crate::tcp_records::random_bytes;
    let has = |v4| {
        let own = bound.listeners.iter().filter_map(|it| it.local_addr().ok());
        own.into_iter().any(|own| own.is_ipv4() == v4)
    };
    let families = interfaces::BoundFamilies {
        v4: has(true),
        v6: has(false),
    };
    let addrs = match loopback_only {
        true => Vec::new(),
        false => local_addrs(families),
    };
    let told = crate::proto::EarlyUdpListener {
        port: bound.port,
        secret: random(udp::SECRET_LEN),
        token: random(crate::proto::EarlyUdpListener::TOKEN_LEN),
        addrs: addrs.into_iter().map(|(address, _)| address).collect(),
        client: interfaces::ssh_addresses().map(|(client, _)| client),
    };
    // It has no use for more.
    let client_ports = &asked.client_ports[..asked.client_ports.len().min(2)];
    bound.listen(
        (&told.secret, told.token.clone()),
        client_ports,
        debug,
        None,
        (None, descriptor_session),
        Some(arriving),
    )?;
    Ok(told)
}

/// Tests of a firewall: for how many milliseconds it remembers whom it let in,
/// and optionally how many ports it does not let in, as if a router at the
/// client's end had changed them.
#[cfg(debug_assertions)]
pub(crate) fn protect_for_test(port: u16) {
    let Ok(firewall) = std::env::var("SYQ_TEST_UDP_FIREWALL") else {
        return;
    };
    let mut numbers = firewall.split(',').map(|number| number.parse().unwrap());
    let remembers = Duration::from_millis(numbers.next().unwrap());
    udp::protect_for_test(port, remembers, numbers.next().unwrap_or(0) as usize);
}

fn serve_connection(
    stream: udp::Stream,
    token: Vec<u8>,
    descriptor_session: DescriptorSessionSlot,
    pacing: Option<Arc<crate::bwlimit::transport::Budget>>,
    (checker, arriving): (
        Option<Checker>,
        Option<Arc<crate::fsops::arriving::Arriving>>,
    ),
) -> Result<()> {
    stream.set_read_deadline(Some(Instant::now() + Duration::from_secs(10)));
    let handshake_pending = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (reader, writer) = stream.clone().split();
    let output: Box<dyn Write + Send> = match pacing.clone() {
        Some(budget) => {
            let session = descriptor_session.clone();
            let stream = stream.clone();
            let rules = checker.clone();
            stream.send_once();
            Box::new(crate::bwlimit::transport::PacedWriter {
                inner: writer,
                budget,
                unpaced: Some(handshake_pending.clone()),
                stopped: move || {
                    session.is_closed()
                        || stream.is_closed()
                        || rules.as_ref().is_some_and(|rules| !rules.is_open())
                },
            })
        }
        None => Box::new(writer),
    };
    serve(
        reader,
        output,
        ServeSession {
            expect_token: Some(token),
            data_socket: Some(DataSocket::Udp(stream)),
            pacing,
            handshake_pending: Some(handshake_pending),
            checker,
            arriving,
            ..ServeSession::new(descriptor_session)
        },
    )
}

/// Pass on the files that come over a connection with the role `FilesAhead`, until the client
/// ends it or nobody wants them any more.
pub(super) fn receive_files<R: Read>(
    mut reader: FrameReader<R>,
    arriving: Option<Arc<crate::fsops::arriving::Arriving>>,
    socket: Option<DataSocket>,
) -> Result<()> {
    let (Some(arriving), Some(DataSocket::Udp(stream))) = (arriving, socket) else {
        bail!("no files are to come over this connection");
    };
    stream.set_read_deadline(None);
    let (counts, stops) = (stream.clone(), stream.clone());
    let begins = arriving.begin(
        move || counts.report().counters.packets_received,
        move || stops.abort(),
    );
    anyhow::ensure!(begins, "nobody waits for these files");
    let connection = crate::fsops::arriving::Connection(arriving);
    reader.set_limit(crate::fsops::arriving::MOST_TOGETHER);
    reader.charge_expansion(crate::wire_budget::ExpansionCharge {
        budget: crate::wire_budget::ExpansionBudget::shared(),
        closed: Box::new(move || stream.is_closed()),
    });
    // It ends without a word.
    while let Ok(message) = reader.read_budgeted::<Request>() {
        let (Request::FilesAhead(files), hold) = message.into_parts() else {
            bail!("unexpected request on a connection for files");
        };
        if files.is_empty() || !connection.0.add(files, hold) {
            break;
        }
    }
    Ok(())
}
