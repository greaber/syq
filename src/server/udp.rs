//! Data connections over UDP (`syq_proto::udp`).

use super::*;
use syq_proto::udp;

/// Listen for data connections over UDP until the session ends. Returns the
/// port: the first of `ports` that is free, which is the TCP listener's own
/// number unless another program has it.
///
/// Many servers are behind a firewall that lets in little more than SSH. But it
/// lets in what answers something that this machine has sent. So this sends
/// something to the client first, at its `client_port` and the address that its
/// SSH connection comes from.
#[allow(clippy::too_many_arguments)]
pub(super) fn listen(
    secret: &[u8],
    token: Vec<u8>,
    ports: (u16, u16),
    client_port: Option<u16>,
    loopback_only: bool,
    debug: bool,
    send_rate: Option<u64>,
    checker: Option<Checker>,
    descriptor_session: DescriptorSessionSlot,
) -> Result<u16> {
    if secret.len() != udp::SECRET_LEN {
        bail!("invalid UDP secret");
    }
    let pacing = listener_budget(send_rate, checker.as_ref(), &descriptor_session)?;
    #[cfg(debug_assertions)]
    let loopback_only = loopback_only || std::env::var_os("SYQ_TEST_TCP_LOOPBACK_ONLY").is_some();
    let (port, listeners) = udp::bind(ports.0, ports.1, loopback_only)
        .with_context(|| format!("no free UDP port in {}-{}", ports.0, ports.1))?;
    #[cfg(debug_assertions)]
    protect_for_test(port);
    let ssh = super::interfaces::ssh_addresses();
    if let Some((client_port, (client, here))) = client_port.zip(ssh) {
        // Without a firewall in the way, nothing depends on this.
        let _ = udp::let_in(&listeners, (client, client_port).into(), Some(here));
    }
    let live = Arc::new(AtomicU32::new(0));
    let restricted = checker.is_some();
    let may_let_in = move |ip| !restricted || ssh.is_some_and(|(client, _)| client == ip);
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
        let (token, session, pacing) = (token.clone(), descriptor_session.clone(), pacing.clone());
        let checker = checker.clone();
        let served = live.clone();
        let started = std::thread::Builder::new().spawn(move || {
            if let Err(error) = serve_connection(stream, token, session, pacing, checker) {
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
    udp::serve_with_policy(listeners, secret, may_let_in, None, accept, ended)
        .context("start the UDP listener")?;
    Ok(port)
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
    checker: Option<Checker>,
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
            ..ServeSession::new(descriptor_session)
        },
    )
}
