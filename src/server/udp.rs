//! Data connections over UDP (`syq_proto::udp`).

use super::*;
use syq_proto::udp;

/// Listen for data connections over UDP until the session ends. Returns the
/// port: the first of `ports` that is free, which is the TCP listener's own
/// number unless another program has it.
pub(super) fn listen(
    secret: &[u8],
    token: Vec<u8>,
    ports: (u16, u16),
    loopback_only: bool,
    debug: bool,
    send_rate: Option<u64>,
    descriptor_session: DescriptorSessionSlot,
) -> Result<u16> {
    if secret.len() != udp::SECRET_LEN {
        bail!("invalid UDP secret");
    }
    let pacing = send_rate
        .map(|rate| {
            descriptor_session
                .send_budget(rate)
                .map(|(budget, _)| budget)
        })
        .transpose()?;
    #[cfg(debug_assertions)]
    let loopback_only = loopback_only || std::env::var_os("SYQ_TEST_TCP_LOOPBACK_ONLY").is_some();
    let (port, listeners) = udp::bind(ports.0, ports.1, loopback_only)
        .with_context(|| format!("no free UDP port in {}-{}", ports.0, ports.1))?;
    let live = Arc::new(AtomicU32::new(0));
    let ended = descriptor_session.clone();
    let accept = move |stream: udp::Stream| {
        // Only a peer that knows the secret gets this far.
        if live.fetch_add(1, Relaxed) >= MAX_LIVE_TCP_CONNECTIONS {
            live.fetch_sub(1, Relaxed);
            return false;
        }
        let (token, session, pacing) = (token.clone(), descriptor_session.clone(), pacing.clone());
        let served = live.clone();
        let started = std::thread::Builder::new().spawn(move || {
            if let Err(error) = serve_connection(stream, token, session, pacing) {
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
    udp::serve(listeners, secret, accept, move || ended.is_closed())
        .context("start the UDP listener")?;
    Ok(port)
}

fn serve_connection(
    stream: udp::Stream,
    token: Vec<u8>,
    descriptor_session: DescriptorSessionSlot,
    pacing: Option<Arc<crate::bwlimit::transport::Budget>>,
) -> Result<()> {
    stream.set_read_deadline(Some(Instant::now() + Duration::from_secs(10)));
    let handshake_pending = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (reader, writer) = stream.clone().split();
    let output: Box<dyn Write + Send> = match pacing {
        Some(budget) => {
            let session = descriptor_session.clone();
            let stream = stream.clone();
            Box::new(crate::bwlimit::transport::PacedWriter {
                inner: writer,
                budget,
                unpaced: Some(handshake_pending.clone()),
                stopped: move || session.is_closed() || stream.is_closed(),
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
            handshake_pending: Some(handshake_pending),
            allow_tcp: true,
            ..ServeSession::new(descriptor_session)
        },
    )
}
