//! The command machine opens a control login to each named machine, then
//! introduces neighbours. Only the adjacent machines carry payloads. Control
//! messages stay off the data connections, including during negotiation.
use super::{
    adaptive::{History, Policy, Spare},
    pipe::{Key, Login, Pipe},
    Hop, Link, Transport,
};
use crate::{
    cli::{Args, Location, NativeEndpoint, SourceSelection},
    conn::{Endpoint, PathConnection},
    destination::{read_framed, write_framed, DeadlineIo},
    private_broker::BrokerTicket,
    process::CommandExt as _,
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use syq_proto::udp;

type UdpSecret = [u8; udp::SECRET_LEN];

const CONTROL_LIMIT: usize = 1 << 20;
const SETUP_TIMEOUT: Duration = Duration::from_secs(8);
// Allow interactive login before the greeting. Thereafter an exchange
// can include both accepting and authenticating a new connection.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
pub(super) const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);

fn until<T>(inner: &mut T, deadline: Instant) -> DeadlineIo<'_, T> {
    DeadlineIo {
        inner,
        deadline,
        cancelled: Some(&crate::process::signals::operation_is_cancelled),
    }
}

// The greeting is identical on every control channel, and checked by both
// parties before they decode any private message.
fn greeting() -> String {
    format!("syq data path {}\n", crate::identity::build())
}
fn send_identity(output: &mut impl Write) -> Result<()> {
    output.write_all(greeting().as_bytes())?;
    output.flush()?;
    Ok(())
}
fn check_identity(input: impl BufRead) -> Result<()> {
    let mut line = Vec::new();
    input.take(1024).read_until(b'\n', &mut line)?;
    ensure!(
        !line.is_empty(),
        "the data helper closed the connection before sending its build identity"
    );
    ensure!(
        line == greeting().as_bytes(),
        "data helper must run the same syq build"
    );
    Ok(())
}

#[derive(Serialize, Deserialize)]
enum CommandMessage {
    Listen {
        ports: (u16, u16),
        tcp: bool,
        udp: Option<UdpSecret>,
    },
    ListenSsh,
    Join(BrokerTicket),
    Dial {
        destination: Destination,
        key: Key,
        congestion: Option<String>,
    },
    Accept {
        key: Key,
        congestion: Option<String>,
        transport: Transport,
        compare: Option<Policy>,
    },
    Confirm {
        spare: bool,
    },
    Commit {
        rate: u64,
        copy_paced: bool,
        nice: Option<u8>,
    },
    Reset,
    Run {
        role: Role,
        stdio: Option<(u64, Option<u8>)>,
        path_rate: u64,
    },
}

#[derive(Serialize, Deserialize)]
enum Role {
    Forward,
    Engine { key: Option<Key> },
    End { service: Service, key: Option<Key> },
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) enum Service {
    Files,
    Receiver {
        enrollment: String,
        generation: u64,
    },
    Storage {
        bwlimit: u64,
        callback_batch: bool,
        target: Option<crate::s3::StorageTarget>,
    },
}

#[derive(Serialize, Deserialize)]
enum Address {
    Network {
        candidates: Vec<(String, u32)>,
        tcp: Option<u16>,
        udp: Option<u16>,
    },
    Ssh(BrokerTicket),
    Selected(Transport, bool),
    Spare,
    RetryUdp,
}

#[derive(Serialize, Deserialize)]
enum Destination {
    Network {
        candidates: Vec<crate::conn::TcpCandidate>,
        tcp: Option<u16>,
        udp: Option<(u16, UdpSecret)>,
        require_udp: bool,
        compare: Option<Policy>,
    },
    Ssh {
        target: NativeEndpoint,
        rsh: Vec<String>,
        command: String,
        ticket: BrokerTicket,
    },
}
type Answer = Result<Option<Address>, String>;

#[derive(Default)]
struct State {
    listeners: Vec<TcpListener>,
    udp: Option<udp::LinkListener>,
    login: Option<super::login::Waiting>,
    pending: Option<Pipe>,
    spare: Option<Spare>,
    remembered: Option<(crate::conn::SlowUdp, Policy)>,
    connected: Vec<Pipe>,
    control: bool,
}

impl State {
    fn listen(
        &mut self,
        (lo, hi): (u16, u16),
        tcp: bool,
        udp: Option<UdpSecret>,
    ) -> Result<Address> {
        ensure!(
            self.listeners.is_empty() && self.udp.is_none(),
            "already listening"
        );
        let mut bound = Vec::new();
        let tcp = tcp.then(|| crate::server::bind_data_listeners(lo, hi, false));
        let udp = udp.map(|secret| -> Result<_> {
            let loopback =
                cfg!(debug_assertions) && std::env::var_os("SYQ_TEST_TCP_LOOPBACK_ONLY").is_some();
            let (port, sockets) = udp::bind(lo, hi, loopback)
                .with_context(|| format!("no free UDP port in {lo}-{hi}"))?;
            #[cfg(debug_assertions)]
            crate::server::protect_for_test(port);
            let addresses: Vec<_> = sockets.iter().filter_map(|s| s.local_addr().ok()).collect();
            self.udp = Some(udp::LinkListener::new(sockets, &secret)?);
            bound.extend(addresses);
            Ok(port)
        });
        // Either listener alone is enough for an automatic link.
        let tcp = match tcp {
            Some(Ok((port, listeners))) => {
                bound.extend(listeners.iter().filter_map(|l| l.local_addr().ok()));
                self.listeners = listeners;
                Some(port)
            }
            Some(Err(error)) if self.udp.is_none() => return Err(error),
            _ => None,
        };
        let udp = match udp {
            Some(Err(_)) if tcp.is_some() => None,
            other => other.transpose()?,
        };
        Ok(Address::Network {
            candidates: crate::server::data_addresses(bound.into_iter()),
            tcp,
            udp,
        })
    }

    fn setup(&mut self, message: CommandMessage) -> Result<Option<Address>> {
        match message {
            CommandMessage::Listen { ports, tcp, udp } => {
                return self.listen(ports, tcp, udp).map(Some);
            }
            CommandMessage::ListenSsh => {
                let (login, ticket) = super::login::Waiting::start(SETUP_TIMEOUT)?;
                self.login = Some(login);
                return Ok(Some(Address::Ssh(ticket)));
            }
            CommandMessage::Dial {
                destination,
                key,
                congestion,
            } => {
                let (mut pipe, transport) = match destination {
                    Destination::Ssh {
                        target,
                        rsh,
                        command,
                        ticket,
                    } => (
                        ssh_login(&target, rsh, command, ticket)?.encrypted(key, true),
                        Transport::Ssh,
                    ),
                    Destination::Network {
                        candidates,
                        tcp,
                        udp,
                        require_udp,
                        compare,
                    } => match crate::conn::path_connection(candidates, tcp, udp, require_udp)? {
                        PathConnection::Tcp(stream) => (
                            Pipe::tcp(stream, congestion.as_deref(), key, true)?,
                            Transport::Tcp,
                        ),
                        PathConnection::Udp(client, stream, spare) => {
                            if let Some((socket, policy)) = spare.zip(compare) {
                                let history = History::new(&socket, policy);
                                // Leave room for setup if a new, lower
                                // cap would take most of the deadline to
                                // pay for the data-sized TCP greeting.
                                if history.tcp.is_remembered()
                                    && policy.probe_cost() < SETUP_TIMEOUT / 2
                                {
                                    self.remembered = Some((history.tcp, policy));
                                    if !policy.quiet {
                                        crate::output::diagnostic!(
                                            "syq: data link {}: using encrypted TCP because UDP was slower within the last day", policy.number
                                        );
                                    }
                                    (Pipe::tcp(socket, None, key, true)?, Transport::Tcp)
                                } else {
                                    if !history.udp.is_remembered() {
                                        self.spare =
                                            Spare::open(socket, key, policy, Some(history)).ok();
                                    }
                                    (Pipe::udp(stream, client), Transport::Udp)
                                }
                            } else {
                                (Pipe::udp(stream, client), Transport::Udp)
                            }
                        }
                    },
                };
                pipe.timeout(Some(SETUP_TIMEOUT))?;
                if let Some((_, policy)) = &self.remembered {
                    policy.greet(&mut pipe)?;
                } else {
                    pipe.hello()?;
                }
                self.pending = Some(pipe);
                let adaptive = self.spare.is_some() || self.remembered.is_some();
                return Ok(Some(Address::Selected(transport, adaptive)));
            }
            CommandMessage::Accept {
                key,
                congestion,
                transport,
                compare,
            } => {
                let mut listeners = std::mem::take(&mut self.listeners);
                let udp = self.udp.take();
                let mut pipe = match transport {
                    Transport::Ssh => self
                        .login
                        .take()
                        .context("missing SSH login")?
                        .accept(SETUP_TIMEOUT)?
                        .encrypted(key.clone(), false),
                    Transport::Tcp => Pipe::tcp(
                        accept(std::mem::take(&mut listeners))?,
                        congestion.as_deref(),
                        key.clone(),
                        false,
                    )?,
                    Transport::Udp => {
                        let udp = udp.context("missing UDP listener")?;
                        let stream = udp.accept(SETUP_TIMEOUT)?;
                        #[cfg(debug_assertions)]
                        if std::env::var_os("SYQ_TEST_UDP_CONNECT_FAILS").is_some() {
                            bail!("injected UDP setup failure");
                        }
                        Pipe::udp(stream, udp)
                    }
                    Transport::Auto => bail!("missing selected transport"),
                };
                pipe.timeout(Some(SETUP_TIMEOUT))?;
                if let Some(policy) = compare.filter(|_| transport == Transport::Tcp) {
                    policy.verify(&mut pipe)?;
                    policy.greet(&mut pipe)?;
                } else {
                    pipe.check()?;
                    // The TCP greeting went out before the UDP greeting. Give
                    // it that flight to arrive, without adding a wait for TCP.
                    if let Some(policy) = compare {
                        self.spare = accept_within(listeners, Duration::ZERO)
                            .and_then(|socket| Spare::open(socket, key, policy, None))
                            .ok();
                    }
                    pipe.hello()?;
                }
                self.pending = Some(pipe);
                return Ok(self.spare.as_ref().map(|_| Address::Spare));
            }
            CommandMessage::Confirm { spare } => {
                if !spare {
                    self.spare = None;
                }
                let pipe = self
                    .pending
                    .as_mut()
                    .context("missing outbound connection")?;
                pipe.timeout(Some(SETUP_TIMEOUT))?;
                if let Some((_, policy)) = &self.remembered {
                    policy.verify(pipe)?;
                } else {
                    pipe.check()?;
                }
            }
            CommandMessage::Commit {
                rate,
                copy_paced,
                nice,
            } => {
                let pipe = self.pending.take().context("missing data connection")?;
                pipe.timeout(None)?;
                ensure!(self.connected.len() < 2, "too many data connections");
                self.remembered = None;
                let pipe = match self.spare.take() {
                    Some(spare) => spare.attach(pipe),
                    None => pipe,
                };
                self.connected.push(pipe.paced(rate, copy_paced, nice)?);
            }
            CommandMessage::Reset => {
                self.listeners.clear();
                self.udp = None;
                self.login = None;
                self.pending = None;
                self.spare = None;
                if let Some((history, _)) = self.remembered.take() {
                    history.forget();
                    return Ok(Some(Address::RetryUdp));
                }
            }
            CommandMessage::Run { .. } | CommandMessage::Join(_) => {
                bail!("unexpected data helper start")
            }
        }
        Ok(None)
    }
}

fn accept(listeners: Vec<TcpListener>) -> Result<TcpStream> {
    accept_within(listeners, SETUP_TIMEOUT)
}

fn accept_within(listeners: Vec<TcpListener>, timeout: Duration) -> Result<TcpStream> {
    for listener in &listeners {
        listener.set_nonblocking(true)?;
    }
    wait_for_greeting(&listeners, timeout, TcpListener::accept)
}

fn wait_for_greeting(
    listeners: &[TcpListener],
    timeout: Duration,
    mut accept: impl FnMut(&TcpListener) -> io::Result<(TcpStream, std::net::SocketAddr)>,
) -> Result<TcpStream> {
    let deadline = Instant::now() + timeout;
    // The selected probe sends the authenticated greeting. The rest
    // close without sending anything, regardless of accept order.
    let mut waiting = Vec::new();
    loop {
        for listener in listeners {
            while waiting.len() < 128 {
                match accept(listener) {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(true)?;
                        waiting.push(stream);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error.into()),
                }
            }
        }
        let mut i = 0;
        while i < waiting.len() {
            match waiting[i].peek(&mut [0]) {
                Ok(0) => {
                    waiting.swap_remove(i);
                }
                Ok(_) => {
                    let stream = waiting.swap_remove(i);
                    stream.set_nonblocking(false)?;
                    return Ok(stream);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => i += 1,
                Err(_) => {
                    waiting.swap_remove(i);
                }
            }
        }
        ensure!(waiting.len() < 128, "too many waiting data connections");
        ensure!(
            Instant::now() < deadline,
            "timed out waiting for a data connection"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

// Explicit SSH between neighbours uses an ordinary noninteractive login.
// The joining syq can only hand off this login to the waiting syq.
fn ssh_command(target: &NativeEndpoint, rsh: &[String]) -> Result<Command> {
    let (program, options) = rsh.split_first().context("missing remote shell")?;
    let mut command = Command::new(program);
    // An arbitrary --rsh accepts the same host and command operands as
    // for other syq logins. Only add OpenSSH options for SSH itself.
    let ssh = program.ends_with("ssh");
    if ssh {
        command.args(crate::conn::PERSISTENT_NO_FORWARDING).args([
            "-T",
            "-oBatchMode=yes",
            "-oConnectTimeout=8",
        ]);
    }
    command.args(options);
    if ssh {
        // OpenSSH uses the first value. Respect an explicit --rsh
        // cipher list here as on the control login.
        command.args(["-o", crate::conn::CIPHERS]);
    }
    if let Some(user) = &target.user {
        command.arg("-l").arg(user);
    }
    if ssh {
        if let Some(port) = target.port {
            command.arg("-p").arg(port.to_string());
        }
        command.arg("--");
    }
    command.arg(&target.host);
    Ok(command)
}

fn ssh_login(
    target: &NativeEndpoint,
    rsh: Vec<String>,
    remote: String,
    ticket: BrokerTicket,
) -> Result<Pipe> {
    let mut child = Login(
        ssh_command(target, &rsh)?
            .arg(remote)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn_guarded()?,
    );
    identify_within(&mut child.0, SETUP_TIMEOUT)?;
    call(&mut child.0, CommandMessage::Join(ticket))?;
    let mut pipe = Pipe::ssh(&mut child.0);
    pipe.lifetime.logins.push(child);
    Ok(pipe)
}

fn setup(engine: bool) -> Result<Option<(State, Role)>> {
    let mut input = io::stdin();
    let mut output = io::stdout();
    send_identity(&mut output)?;
    check_identity(input.lock())?;
    let mut state = State::default();
    let role = loop {
        let message = read_framed(&mut input, CONTROL_LIMIT, "data path setup")?;
        if let CommandMessage::Join(ticket) = message {
            ensure!(
                !engine
                    && state.connected.is_empty()
                    && state.pending.is_none()
                    && state.listeners.is_empty()
                    && state.udp.is_none()
                    && state.login.is_none(),
                "unexpected data login"
            );
            let handed = match super::login::join(ticket, SETUP_TIMEOUT) {
                Ok(handed) => handed,
                Err(error) => {
                    let reply = Answer::Err(format!("join SSH data link: {error:#}"));
                    write_framed(&mut output, &reply, CONTROL_LIMIT, "data login")?;
                    return Ok(None);
                }
            };
            // Until this acknowledgement the peer sends no payload, so
            // stdin cannot have read ahead into the encrypted records.
            write_framed(&mut output, &Answer::Ok(None), CONTROL_LIMIT, "data login")?;
            crate::descriptor_broker::release_standard_streams()?;
            handed.wait()?;
            return Ok(None);
        }
        if let CommandMessage::Run {
            role,
            stdio,
            path_rate,
        } = message
        {
            ensure!(
                engine == matches!(role, Role::Engine { .. }) && (!engine || stdio.is_none()),
                "unexpected data path role"
            );
            let expected = if matches!(role, Role::Forward) { 2 } else { 1 };
            ensure!(
                state.connected.len() + usize::from(stdio.is_some()) == expected,
                "incomplete data path"
            );
            write_framed(
                &mut output,
                &Answer::Ok(None),
                CONTROL_LIMIT,
                "data path ready",
            )?;
            if let Some((rate, nice)) = stdio {
                state
                    .connected
                    .insert(0, Pipe::plain(input, output).paced(rate, false, nice)?);
            } else if !engine {
                state.control = true;
                // A helper with separate data links has no other use for its control input.
                // Tear it down promptly if the machine that started it goes away.
                std::thread::Builder::new()
                    .name("data-control".into())
                    .spawn(move || {
                        let _ = input.read(&mut [0]);
                        crate::output::exit(0);
                    })?;
            }
            if !matches!(role, Role::Forward) {
                state.connected[0].path_rate = path_rate;
            }
            break role;
        }
        let answer: Answer = state.setup(message).map_err(|error| format!("{error:#}"));
        write_framed(&mut output, &answer, CONTROL_LIMIT, "data path setup")?;
    };
    Ok(Some((state, role)))
}

pub(crate) fn receive() -> Result<Pipe> {
    let (mut state, role) = setup(true)?.context("missing remote data engine")?;
    let Role::Engine { key } = role else {
        unreachable!()
    };
    let mut pipe = state.connected.pop().unwrap();
    if let Some(key) = key {
        pipe = pipe.encrypted(key, true);
    }
    confirm(&mut pipe)?;
    Ok(pipe)
}

fn confirm(pipe: &mut Pipe) -> Result<()> {
    pipe.timeout(Some(CONTROL_TIMEOUT))?;
    pipe.hello()?;
    pipe.check().context("confirm data path")?;
    pipe.timeout(None)
}

pub(crate) fn serve() -> Result<()> {
    let Some((state, role)) = setup(false)? else {
        return Ok(());
    };
    let control = state.control;
    let result = run(state.connected, role);
    if control && finished(&result) {
        let mut output = io::stdout();
        output.write_all(&[super::pipe::FINISHED])?;
        output.flush()?;
    }
    result
}

// An engine can close its end while the helper still has a final HTTP/2
// frame to write. Report the same peer close as a forwarder would, so the
// watcher doesn't interrupt the engine as it saves the copy result. This
// only affects the control notification. The helper keeps its own error.
fn finished(result: &Result<()>) -> bool {
    match result {
        Ok(()) => true,
        Err(error) => error
            .downcast_ref::<h2::Error>()
            .and_then(h2::Error::get_io)
            .is_some_and(super::pipe::peer_closed),
    }
}

fn run(connected: Vec<Pipe>, role: Role) -> Result<()> {
    let mut connections = connected.into_iter();
    let pipe = connections.next().unwrap();
    match role {
        Role::Engine { .. } => unreachable!(),
        Role::Forward => pipe.relay(connections.next().unwrap()),
        Role::End { service, key } => {
            let mut pipe = match key {
                Some(key) => pipe.encrypted(key, false),
                None => pipe,
            };
            pipe.check()?;
            pipe.hello()?;
            match service {
                Service::Files => super::files::serve(pipe, None),
                Service::Receiver {
                    enrollment,
                    generation,
                } => super::files::serve(pipe, Some((enrollment, generation))),
                Service::Storage {
                    bwlimit,
                    callback_batch,
                    target,
                } => crate::s3::serve_path(pipe, target, bwlimit, callback_batch),
            }
        }
    }
}

struct Remote {
    host: NativeEndpoint,
    login: Login,
}
/// An SSH client can close stdout just before exiting with the launcher's
/// missing-build status. Only a failed startup may trigger installation.
pub(crate) fn identify_helper(child: &mut Child) -> Result<Option<std::process::ExitStatus>> {
    let Err(error) = identify(child) else {
        return Ok(None);
    };
    child.stdin.take();
    let deadline = Instant::now() + SETUP_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait()? {
            if crate::remote_helper::needs_install(status.code()) {
                return Ok(Some(status));
            }
            return Err(error);
        }
        if Instant::now() >= deadline || crate::process::signals::operation_is_cancelled() {
            return Err(error);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

impl Remote {
    fn here() -> Result<Self> {
        let mut login = Login(
            crate::process::self_command()?
                .arg("--internal-data-hop")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn_guarded()?,
        );
        identify(&mut login.0)?;
        Ok(Self {
            host: NativeEndpoint {
                host: ".".to_owned(),
                user: None,
                port: None,
            },
            login,
        })
    }

    fn spec(args: &Args, host: &NativeEndpoint) -> Result<crate::conn::RemoteSpec> {
        let location = Location {
            host: Some(host.host.clone()),
            user: host.user.clone(),
            port: host.port,
            path: Vec::new(),
            selection: SourceSelection::Named,
        };
        let Endpoint::Remote(spec) = crate::transfer::endpoint(&location, args)? else {
            bail!("data path needs an SSH helper")
        };
        Ok(spec)
    }

    fn spawn(spec: &crate::conn::RemoteSpec) -> Result<Login> {
        Ok(Login(
            spec.helper_command(&["--internal-data-hop".into()])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn_guarded()?,
        ))
    }

    fn launch(args: &Args, hops: &[(Hop, Link)]) -> Result<Vec<Self>> {
        // Start independent logins before waiting for their greetings.
        // Bound simultaneous authentication even when aliases share an
        // sshd. Never let multiple logins compete for a password prompt.
        let batch = if hops.len() == 1 || may_prompt() {
            1
        } else {
            4
        };
        let mut nodes = Vec::with_capacity(hops.len());
        for group in hops.chunks(batch) {
            let mut opening = Vec::new();
            for (hop, _) in group {
                if let Hop::Server(host) = hop {
                    let spec = Self::spec(args, host)?;
                    let login = Self::spawn(&spec)
                        .with_context(|| format!("start data helper {}", host.label()))?;
                    opening.push((host, spec, login));
                }
            }
            // Let the whole batch authenticate before retrying a dropped
            // login. Multiple names may share an sshd with MaxStartups=1.
            let parallel = opening.len() > 1;
            let mut ready = Vec::new();
            for (host, spec, mut login) in opening {
                let first = match identify_helper(&mut login.0) {
                    Ok(None) => Some(Some(login)),
                    Ok(Some(_)) if spec.bootstrap_helper => Some(None),
                    Ok(Some(_)) => bail!("syq data helper unavailable on {}", host.label()),
                    Err(_)
                        if parallel
                            && login.0.try_wait()?.and_then(|s| s.code()) == Some(255)
                            && !crate::process::signals::operation_is_cancelled() =>
                    {
                        None
                    }
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("start data helper {}", host.label()))
                    }
                };
                ready.push((spec, first));
            }
            // Bootstrap in route order, with at most one login at a time.
            let mut ready = ready.into_iter();
            for (hop, _) in group {
                let Hop::Server(host) = hop else {
                    nodes.push(Self::here()?);
                    continue;
                };
                let (spec, mut first) = ready.next().unwrap();
                let login = spec
                    .with_helper(
                        |_| {
                            if let Some(result) = first.take() {
                                return Ok(result);
                            }
                            let mut login = Self::spawn(&spec)?;
                            Ok(identify_helper(&mut login.0)?.is_none().then_some(login))
                        },
                        |result| matches!(result, Ok(None)),
                    )
                    .with_context(|| format!("start data helper {}", host.label()))?;
                nodes.push(Self {
                    host: host.clone(),
                    login: login.context("syq data helper unavailable")?,
                });
            }
        }
        Ok(nodes)
    }

    fn call(&mut self, message: CommandMessage) -> Result<Option<Address>> {
        call(&mut self.login.0, message)
    }
}

fn may_prompt() -> bool {
    // ssh can read its controlling terminal even with stdin piped.
    [
        "SSH_ASKPASS",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "SSH_ASKPASS_REQUIRE",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some())
        || !std::fs::File::open("/dev/tty").is_err_and(|e| {
            matches!(
                e.raw_os_error(),
                Some(libc::ENXIO | libc::ENODEV | libc::ENOENT)
            )
        })
}

fn identify(child: &mut Child) -> Result<()> {
    identify_within(child, LOGIN_TIMEOUT)
}

fn identify_within(child: &mut Child, timeout: Duration) -> Result<()> {
    check_identity(BufReader::new(until(
        child.stdout.as_mut().context("missing setup channel")?,
        Instant::now() + timeout,
    )))?;
    send_identity(&mut until(
        child.stdin.as_mut().context("missing setup channel")?,
        Instant::now() + CONTROL_TIMEOUT,
    ))
}

fn call(child: &mut Child, message: CommandMessage) -> Result<Option<Address>> {
    let deadline = request(child, message)?;
    answer(child, deadline)
}

fn request(child: &mut Child, message: CommandMessage) -> Result<Instant> {
    let deadline = Instant::now() + CONTROL_TIMEOUT;
    write_framed(
        &mut until(child.stdin.as_mut().unwrap(), deadline),
        &message,
        CONTROL_LIMIT,
        "data path request",
    )?;
    Ok(deadline)
}

fn answer(child: &mut Child, deadline: Instant) -> Result<Option<Address>> {
    let reply: Answer = read_framed(
        &mut until(child.stdout.as_mut().unwrap(), deadline),
        CONTROL_LIMIT,
        "data path reply",
    )?;
    reply.map_err(anyhow::Error::msg)
}

enum Peer<'a> {
    Here(&'a mut State),
    Server(&'a mut Remote),
    Engine(&'a mut Child, &'a NativeEndpoint),
}
impl Peer<'_> {
    fn call(&mut self, message: CommandMessage) -> Result<Option<Address>> {
        match self {
            Self::Here(state) => state.setup(message),
            Self::Server(remote) => remote.call(message),
            Self::Engine(child, _) => call(child, message),
        }
    }
    fn host(&self) -> Option<&NativeEndpoint> {
        match self {
            Self::Here(_) => None,
            Self::Server(remote) => Some(&remote.host),
            Self::Engine(_, host) => Some(host),
        }
    }
    fn connect(
        &mut self,
        next: &mut Self,
        link: Link,
        args: &Args,
        position: Position,
    ) -> Result<Transport> {
        let result = self.try_link(next, link, args, position);
        // A dot in a server-to-storage path is a local helper. It
        // cannot carry data on the engine's control channel, so use a
        // separate local SSH login to its neighbour if direct setup failed.
        if link.transport == Transport::Auto
            && args.tcp_congestion.is_none()
            && [self.host(), next.host()]
                .into_iter()
                .flatten()
                .any(|host| host.host == ".")
        {
            if let Err(error) = result {
                self.call(CommandMessage::Reset)?;
                next.call(CommandMessage::Reset)?;
                if !args.quiet {
                    crate::output::diagnostic!(
                        "syq: using SSH from this machine (data connection setup failed: {error:#})"
                    );
                }
                return self.try_link(
                    next,
                    Link {
                        transport: Transport::Ssh,
                        ..link
                    },
                    args,
                    position,
                );
            }
        }
        result
    }

    fn try_link(
        &mut self,
        next: &mut Self,
        link: Link,
        args: &Args,
        position: Position,
    ) -> Result<Transport> {
        let transport = match link.transport {
            Transport::Auto if args.no_udp || args.tcp_congestion.is_some() => Transport::Tcp,
            other => other,
        };
        let label = |peer: &Self| {
            peer.host()
                .map_or_else(|| ".".to_owned(), NativeEndpoint::label)
        };
        let compare = (transport == Transport::Auto).then(|| {
            Policy::new(
                args,
                position.number,
                !position.pull,
                label(self),
                label(next),
            )
        });
        let selected = match self.attempt(next, transport, args, compare) {
            Ok(selected) => selected,
            Err(first) => {
                self.call(CommandMessage::Reset)?;
                next.call(CommandMessage::Reset)?;
                next.attempt(self, transport, args, compare.map(Policy::reverse)).with_context(|| {
                    format!("could not establish data link in either direction (first attempt: {first:#})")
                })?
            }
        };
        let commit = || CommandMessage::Commit {
            rate: link.bwlimit,
            nice: args.transfer.nice().filter(|_| !args.dry_run),
            copy_paced: args.transfer.bwlimit_bytes > 0
                || args
                    .route
                    .path
                    .as_ref()
                    .is_some_and(|path| path.links.iter().any(|link| link.bwlimit != 0)),
        };
        self.call(commit())?;
        next.call(commit())?;
        if args.verbose >= 2 && !args.quiet {
            let name = match selected {
                Transport::Tcp => "encrypted TCP",
                Transport::Udp => "encrypted UDP",
                Transport::Ssh => "SSH",
                Transport::Auto => unreachable!(),
            };
            crate::output::diagnostic!(
                "syq: data link between {} and {}: {name}",
                label(self),
                label(next)
            );
        }
        Ok(selected)
    }

    fn attempt(
        &mut self,
        to: &mut Self,
        requested: Transport,
        args: &Args,
        compare: Option<Policy>,
    ) -> Result<Transport> {
        let result = self.open_link(to, requested, args, compare);
        if requested == Transport::Auto {
            if let Err(error) = &result {
                // A failed remembered TCP greeting must not lose working
                // UDP, even on a network that permits only this direction.
                if matches!(self.call(CommandMessage::Reset)?, Some(Address::RetryUdp)) {
                    to.call(CommandMessage::Reset)?;
                    if !args.quiet {
                        crate::output::diagnostic!(
                            "syq: trying UDP for this link (remembered TCP setup failed: {error:#})"
                        );
                    }
                    return self.open_link(to, Transport::Udp, args, None);
                }
            }
        }
        result
    }

    fn open_link(
        &mut self,
        to: &mut Self,
        requested: Transport,
        args: &Args,
        compare: Option<Policy>,
    ) -> Result<Transport> {
        let destination = if requested == Transport::Ssh {
            let target = to
                .host()
                .filter(|h| h.host != ".")
                .context("the invoking machine must start this SSH link")?
                .clone();
            let Some(Address::Ssh(ticket)) = to.call(CommandMessage::ListenSsh)? else {
                bail!("missing SSH data listener")
            };
            let command =
                Remote::spec(args, &target)?.program_command(&["--internal-data-hop".into()]);
            // Never forward the command machine's SSH options to
            // another login. A remote dialer uses its own account.
            let rsh = if self.host().is_some_and(|host| host.host == ".") {
                crate::cli::parse_rsh(&args.rsh)?
            } else {
                vec!["ssh".to_owned()]
            };
            Destination::Ssh {
                target,
                rsh,
                command,
                ticket,
            }
        } else {
            let ports = crate::conn::parse_ports(&args.tcp_ports)?;
            let require_udp = requested == Transport::Udp;
            let secret = (requested != Transport::Tcp).then(|| {
                crate::tcp_records::random_bytes(udp::SECRET_LEN)
                    .try_into()
                    .unwrap()
            });
            let Some(Address::Network {
                candidates,
                tcp,
                udp,
            }) = to.call(CommandMessage::Listen {
                ports,
                tcp: !require_udp,
                udp: secret,
            })?
            else {
                bail!("missing data listener")
            };
            ensure!(
                (tcp.is_some() || udp.is_some())
                    && !(tcp.is_some() && require_udp || udp.is_some() && secret.is_none())
                    && tcp
                        .into_iter()
                        .chain(udp)
                        .all(|port| crate::conn::is_requested_port(port, ports)),
                "unexpected data listener transport or port"
            );
            let server = to
                .host()
                .filter(|host| host.host != ".")
                .map(|host| Remote::spec(args, host))
                .transpose()?;
            Destination::Network {
                candidates: crate::conn::path_candidates(candidates, server.as_ref())?,
                tcp,
                udp: udp.zip(secret),
                require_udp,
                compare,
            }
        };
        let key = Key::fresh();
        let congestion = args.tcp_congestion.clone();
        let Some(Address::Selected(transport, adaptive)) = self.call(CommandMessage::Dial {
            destination,
            key: key.clone(),
            congestion: congestion.clone(),
        })?
        else {
            bail!("missing data transport")
        };
        ensure!(
            requested == transport && transport != Transport::Auto
                || requested == Transport::Auto
                    && matches!(transport, Transport::Tcp | Transport::Udp),
            "data link did not use the requested transport"
        );
        ensure!(!adaptive || compare.is_some(), "unexpected TCP comparison");
        let confirmed = to
            .call(CommandMessage::Accept {
                key,
                congestion,
                transport,
                compare: compare.filter(|_| adaptive).map(Policy::reverse),
            })
            .and_then(|reply| {
                self.call(CommandMessage::Confirm {
                    spare: adaptive
                        && transport == Transport::Udp
                        && matches!(reply, Some(Address::Spare)),
                })
            });
        if let Err(error) = confirmed {
            if requested != Transport::Auto || transport != Transport::Udp {
                return Err(error);
            }
            // A probe got through but the stream did not. Try TCP in this
            // direction before reversing the link, with fresh keys.
            self.call(CommandMessage::Reset)?;
            to.call(CommandMessage::Reset)?;
            if !args.quiet {
                crate::output::diagnostic!(
                    "syq: trying TCP for this link (UDP setup failed: {error:#})"
                );
            }
            return self.open_link(to, Transport::Tcp, args, None);
        }
        Ok(transport)
    }
}

/// A sequence from the machine running this end of the transfer to the
/// service. The first link can use the control login itself. No fallback is
/// allowed to omit a named machine.
pub(crate) fn connect(
    args: &Args,
    hops: &[(Hop, Link)],
    service: Service,
    pull: bool,
) -> Result<Pipe> {
    let Start::Local(pipe) = establish(args, hops, service, pull, None)? else {
        unreachable!()
    };
    Ok(pipe)
}

enum Start {
    Local(Pipe),
    Remote(super::pipe::Lifetime),
}

pub(super) fn remote(
    args: &Args,
    hops: &[(Hop, Link)],
    service: Service,
    child: &mut Child,
    host: &NativeEndpoint,
) -> Result<super::pipe::Lifetime> {
    let pull = args
        .storage
        .options
        .as_ref()
        .is_some_and(|s| s.route == crate::s3::Route::Download);
    let Start::Remote(guard) = establish(args, hops, service, pull, Some((child, host)))? else {
        unreachable!()
    };
    Ok(guard)
}

#[derive(Clone, Copy)]
struct Position {
    number: usize,
    pull: bool,
}

fn establish(
    args: &Args,
    hops: &[(Hop, Link)],
    service: Service,
    pull: bool,
    mut engine: Option<(&mut Child, &NativeEndpoint)>,
) -> Result<Start> {
    let path = args.route.path.as_ref().context("missing data path")?;
    let storage = usize::from(matches!(service, Service::Storage { .. }));
    let position = |index| Position {
        number: if pull {
            storage + hops.len() - index
        } else {
            path.links.len() - storage - hops.len() + index + 1
        },
        pull,
    };
    let mut nodes = Remote::launch(args, hops)?;
    let mut local = State::default();
    let first = *hops
        .first()
        .map(|(_, link)| link)
        .context("empty data path")?;
    let mut stdio = false;
    let mut udp = false;
    if let Some((child, host)) = engine.as_mut() {
        udp = Peer::Engine(child, host)
            .connect(&mut Peer::Server(&mut nodes[0]), first, args, position(0))
            .with_context(|| {
                format!(
                    "establish link between {} and {}",
                    host.label(),
                    hops[0].0.label()
                )
            })?
            == Transport::Udp;
    } else if first.transport == Transport::Ssh {
        stdio = true;
    } else {
        let result = Peer::Here(&mut local).connect(
            &mut Peer::Server(&mut nodes[0]),
            first,
            args,
            position(0),
        );
        udp = matches!(result, Ok(Transport::Udp));
        if let Err(error) = result {
            if first.transport != Transport::Auto || args.tcp_congestion.is_some() {
                return Err(error).context("establish first syq data link");
            }
            Peer::Here(&mut local).call(CommandMessage::Reset)?;
            nodes[0].call(CommandMessage::Reset)?;
            if !args.quiet {
                crate::output::diagnostic!(
                    "syq: using SSH for the link to {} (data connection setup failed: {error:#})",
                    hops[0].0.label()
                );
            }
            stdio = true;
        }
    }
    for i in 1..nodes.len() {
        let (left, right) = nodes.split_at_mut(i);
        udp |= Peer::Server(&mut left[i - 1])
            .connect(
                &mut Peer::Server(&mut right[0]),
                hops[i].1,
                args,
                position(i),
            )
            .with_context(|| {
                format!(
                    "data link between {} and {}",
                    hops[i - 1].0.label(),
                    hops[i].0.label()
                )
            })?
            == Transport::Udp;
    }
    let key = (nodes.len() > 1).then(Key::fresh);
    // Both endpoints must size their frames for the slowest link,
    // including one between two intermediate helpers.
    let path_rate = Link::slowest(hops.iter().map(|(_, link)| link)).unwrap_or(0);
    let mut end = Some(Role::End {
        service,
        key: key.clone(),
    });
    let nice = args.transfer.nice().filter(|_| !args.dry_run);
    // Every link has committed. Send all start requests before waiting
    // for the replies, even when the logins had to be interactive.
    let mut deadlines = Vec::with_capacity(nodes.len());
    for (i, node) in nodes.iter_mut().enumerate().rev() {
        deadlines.push(request(
            &mut node.login.0,
            CommandMessage::Run {
                role: end.take().unwrap_or(Role::Forward),
                stdio: (i == 0 && stdio).then_some((first.bwlimit, nice)),
                path_rate,
            },
        )?);
    }
    for (node, deadline) in nodes.iter_mut().rev().zip(deadlines) {
        answer(&mut node.login.0, deadline)?;
    }
    if let Some((child, _)) = engine {
        call(
            child,
            CommandMessage::Run {
                role: Role::Engine { key },
                stdio: None,
                path_rate,
            },
        )?;
        let mut guard = super::pipe::Lifetime::default();
        guard
            .logins
            .extend(nodes.into_iter().map(|node| node.login));
        guard.watch_logins = udp;
        guard.watch_remote(child)?;
        return Ok(Start::Remote(guard));
    }
    let mut pipe = if stdio {
        if args.verbose >= 2 && !args.quiet {
            crate::output::diagnostic!("syq: data link between . and {}: SSH", hops[0].0.label());
        }
        let child = &mut nodes[0].login.0;
        Pipe::ssh(child).paced(first.bwlimit, false, nice)?
    } else {
        local.connected.pop().unwrap()
    };
    pipe.lifetime
        .logins
        .extend(nodes.into_iter().map(|node| node.login));
    pipe.lifetime.watch_logins = udp;
    pipe.path_rate = path_rate;
    if let Some(key) = key {
        pipe = pipe.encrypted(key, true);
    }
    confirm(&mut pipe)?;
    Ok(Start::Local(pipe))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_last_frame_after_peer_close_is_not_a_lost_helper() {
        let (client, helper) = tokio::io::duplex(8192);
        let (client, helper) =
            tokio::join!(h2::client::handshake(client), h2::server::handshake(helper));
        let mut helper = helper.unwrap();
        drop(client.unwrap());
        helper.abrupt_shutdown(h2::Reason::NO_ERROR);
        let error = helper.accept().await.unwrap().unwrap_err();
        assert!(finished(&Err(error.into())));
        assert!(!finished(&Err(
            h2::Error::from(h2::Reason::PROTOCOL_ERROR).into()
        )));
        assert!(!finished(&Err(
            io::Error::from(io::ErrorKind::BrokenPipe).into()
        )));
    }

    #[test]
    fn storage_rejects_an_incomplete_or_impossible_connection_budget() {
        for bytes in [vec![1], vec![0, 0], vec![255, 255]] {
            let pipe = Pipe::plain(io::Cursor::new(bytes), io::sink());
            assert!(crate::s3::Gateway::new(pipe).is_err());
        }
    }

    #[test]
    fn neighbour_logins_preserve_the_callers_cipher_choice() {
        let host = NativeEndpoint {
            user: None,
            host: "destination".into(),
            port: None,
        };
        let chosen = "Ciphers=aes256-gcm@openssh.com";
        let command = ssh_command(&host, &["ssh", "-o", chosen].map(String::from)).unwrap();
        let ciphers: Vec<_> = command
            .get_args()
            .filter_map(|s| s.to_str())
            .filter(|s| s.starts_with("Ciphers="))
            .collect();
        assert_eq!(ciphers, [chosen, crate::conn::CIPHERS]);
        let command = ssh_command(&host, &["custom".into(), "--connect".into()]).unwrap();
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            ["--connect", "destination"]
        );
    }

    #[test]
    fn an_idle_probe_cannot_hide_a_ready_tcp_comparison() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let _idle = TcpStream::connect(address).unwrap();
        let idle = listener.accept().unwrap();
        let mut chosen = TcpStream::connect(address).unwrap();
        let incoming = listener.accept().unwrap();
        chosen.write_all(b"greeting").unwrap();
        // A completed write need not be readable at the peer yet.
        incoming.0.set_read_timeout(Some(SETUP_TIMEOUT)).unwrap();
        assert_eq!(incoming.0.peek(&mut [0]).unwrap(), 1);

        // Both probes are queued on one listener. A single nonblocking
        // pass must accept both, even though the first has no greeting.
        let mut queued = [idle, incoming].into_iter();
        let ready = wait_for_greeting(&[listener], Duration::ZERO, |_| {
            queued
                .next()
                .ok_or_else(|| io::ErrorKind::WouldBlock.into())
        })
        .unwrap();
        assert_eq!(ready.peer_addr().unwrap(), chosen.local_addr().unwrap());
    }

    #[test]
    fn a_listener_can_be_reached_by_its_ssh_address_alone() {
        let args = Args::parse_args(
            &["cp", "file", "--rsh", "/bin/false", "--to", "127.0.0.1"].map(Into::into),
        )
        .unwrap();
        let host = super::super::server(args.native.locations.last().unwrap()).unwrap();
        let spec = Remote::spec(&args, &host).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        // A probe that was not chosen can arrive before the chosen one.
        let unused = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let candidates = crate::conn::path_candidates(Vec::new(), Some(&spec)).unwrap();
        let PathConnection::Tcp(mut selected) =
            crate::conn::path_connection(candidates, Some(port), None, false).unwrap()
        else {
            panic!("only TCP was offered");
        };
        selected.write_all(b"hello").unwrap();
        let stream = accept(vec![listener]).unwrap();
        assert_eq!(stream.peer_addr().unwrap(), selected.local_addr().unwrap());
        drop(unused);
    }

    #[test]
    fn the_missing_build_status_can_follow_eof() {
        // Make the child wait until the parent has observed EOF and
        // closed its input. No scheduler timing is required.
        let mut login = Login(
            Command::new("sh")
                .args(["-c", "exec 1>&-; read -r line; exit 125"])
                .stdout(Stdio::piped())
                .stdin(Stdio::piped())
                .spawn_guarded()
                .unwrap(),
        );
        let status = identify_helper(&mut login.0).unwrap().unwrap();
        assert_eq!(
            status.code(),
            Some(crate::remote_helper::HELPER_MISSING_EXIT)
        );
    }

    #[test]
    fn unanswered_ssh_greetings_have_a_deadline() {
        let mut login = Login(
            Command::new("cat")
                .stdout(Stdio::piped())
                .stdin(Stdio::piped())
                .spawn_guarded()
                .unwrap(),
        );
        let mut pipe = Pipe::ssh(&mut login.0);
        pipe.timeout(Some(Duration::ZERO)).unwrap();
        assert!(pipe.check().is_err());
        pipe.timeout(None).unwrap();
        pipe.hello().unwrap();
        pipe.check().unwrap();
    }
}
