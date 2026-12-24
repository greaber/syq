//! The command machine opens a control login to each named machine, then
//! introduces neighbours. Only the adjacent machines carry payloads. Control
//! messages stay off the data connections, including during TCP negotiation.
use super::{
    pipe::{Key, Login, Pipe},
    Hop, Link, Transport,
};
use crate::{
    cli::{Args, Location, NativeEndpoint, SourceSelection},
    conn::Endpoint,
    destination::{read_framed, write_framed, DeadlineIo},
    process::CommandExt as _,
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CONTROL_LIMIT: usize = 1 << 20;
const SETUP_TIMEOUT: Duration = Duration::from_secs(8);
// Allow interactive login before the greeting. Thereafter an exchange
// can include both accepting and authenticating a new connection.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);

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
        local: bool,
    },
    Dial {
        to: Address,
        tunnel: Option<NativeEndpoint>,
        key: Key,
        congestion: Option<String>,
    },
    Accept {
        key: Key,
        congestion: Option<String>,
    },
    Confirm,
    Commit(u64),
    Reset,
    Run {
        role: Role,
        stdio: Option<u64>,
    },
}

#[derive(Serialize, Deserialize)]
enum Role {
    Forward,
    Engine { key: Option<Key>, bwlimit: u64 },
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
        target: Option<crate::s3::StorageTarget>,
    },
}

#[derive(Serialize, Deserialize)]
struct Address {
    candidates: Vec<SocketAddr>,
    port: u16,
}
type Answer = Result<Option<Address>, String>;

#[derive(Default)]
struct State {
    listeners: Vec<TcpListener>,
    pending: Option<Pipe>,
    connected: Vec<Pipe>,
}

impl State {
    fn setup(&mut self, message: CommandMessage) -> Result<Option<Address>> {
        match message {
            CommandMessage::Listen {
                ports: (lo, hi),
                local,
            } => {
                let (port, listeners) = crate::server::bind_data_listeners(lo, hi, local)?;
                let candidates = crate::server::return_tcp_addresses(&listeners)
                    .into_iter()
                    .filter_map(|(host, _)| host.parse::<IpAddr>().ok())
                    .map(|host| SocketAddr::new(host, port))
                    .collect();
                self.listeners = listeners;
                return Ok(Some(Address { candidates, port }));
            }
            CommandMessage::Dial {
                to,
                tunnel,
                key,
                congestion,
            } => {
                let pipe = if let Some(target) = tunnel {
                    ssh_forward(&target, to.port)?
                } else {
                    Pipe::tcp(dial(to.candidates)?, congestion.as_deref())?
                };
                let mut pipe = pipe.encrypted(key, true);
                pipe.timeout(Some(SETUP_TIMEOUT))?;
                pipe.hello()?;
                self.pending = Some(pipe);
            }
            CommandMessage::Accept { key, congestion } => {
                let listeners = std::mem::take(&mut self.listeners);
                let mut pipe =
                    Pipe::tcp(accept(listeners)?, congestion.as_deref())?.encrypted(key, false);
                pipe.timeout(Some(SETUP_TIMEOUT))?;
                pipe.check()?;
                pipe.hello()?;
                self.pending = Some(pipe);
            }
            CommandMessage::Confirm => {
                self.pending
                    .as_mut()
                    .context("missing outbound connection")?
                    .check()?;
            }
            CommandMessage::Commit(rate) => {
                let pipe = self.pending.take().context("missing data connection")?;
                pipe.timeout(None)?;
                ensure!(self.connected.len() < 2, "too many data connections");
                self.connected.push(pipe.paced(rate));
            }
            CommandMessage::Reset => {
                self.listeners.clear();
                self.pending = None;
            }
            CommandMessage::Run { .. } => bail!("unexpected data helper start"),
        }
        Ok(None)
    }
}

fn dial(addresses: Vec<SocketAddr>) -> Result<TcpStream> {
    // All candidates come from the selected peer, over its control login.
    // Once a TCP connection is established, authenticate that one only.
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let mut failure = None;
    for address in addresses {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&address, left.min(Duration::from_secs(2))) {
            Ok(stream) => return Ok(stream),
            Err(error) => failure = Some(error),
        }
    }
    Err(failure
        .context("the selected neighbour advertised no data addresses")?
        .into())
}

fn accept(listeners: Vec<TcpListener>) -> Result<TcpStream> {
    for listener in &listeners {
        listener.set_nonblocking(true)?;
    }
    let deadline = Instant::now() + SETUP_TIMEOUT;
    loop {
        for listener in &listeners {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false)?;
                    return Ok(stream);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error.into()),
            }
        }
        ensure!(
            Instant::now() < deadline,
            "timed out waiting for a data connection"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

// Explicit SSH between two remote machines uses a login from one neighbour
// to the other. The target only listens on loopback and authenticates the
// forwarded connection just as it would a direct one.
fn ssh_forward(target: &NativeEndpoint, port: u16) -> Result<Pipe> {
    let mut command = Command::new("ssh");
    command.args([
        "-a",
        "-T",
        "-oBatchMode=yes",
        "-oConnectTimeout=8",
        "-W",
        &format!("127.0.0.1:{port}"),
    ]);
    if let Some(port) = target.port {
        command.arg("-p").arg(port.to_string());
    }
    if let Some(user) = &target.user {
        command.arg("-l").arg(user);
    }
    let mut child = Login(
        command
            .arg("--")
            .arg(&target.host)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn_guarded()?,
    );
    let mut pipe = Pipe::plain(
        child.0.stdout.take().unwrap(),
        child.0.stdin.take().unwrap(),
    );
    pipe.lifetime.logins.push(child);
    Ok(pipe)
}

fn setup(engine: bool) -> Result<(State, Role)> {
    let mut input = io::stdin();
    let mut output = io::stdout();
    send_identity(&mut output)?;
    check_identity(input.lock())?;
    let mut state = State::default();
    let role = loop {
        let message = read_framed(&mut input, CONTROL_LIMIT, "data path setup")?;
        if let CommandMessage::Run { role, stdio } = message {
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
            if let Some(rate) = stdio {
                state
                    .connected
                    .insert(0, Pipe::plain(input, output).paced(rate));
            } else if !engine {
                // A TCP-only helper has no other use for its control input.
                // Tear it down promptly if the machine that started it goes away.
                std::thread::Builder::new()
                    .name("data-control".into())
                    .spawn(move || {
                        let _ = input.read(&mut [0]);
                        crate::output::exit(0);
                    })?;
            }
            break role;
        }
        let answer: Answer = state.setup(message).map_err(|error| format!("{error:#}"));
        write_framed(&mut output, &answer, CONTROL_LIMIT, "data path setup")?;
    };
    Ok((state, role))
}

pub(crate) fn receive() -> Result<Pipe> {
    let (mut state, role) = setup(true)?;
    let Role::Engine { key, bwlimit } = role else {
        unreachable!()
    };
    let mut pipe = state.connected.pop().unwrap();
    if let Some(key) = key {
        pipe = pipe.encrypted(key, true);
    }
    confirm(&mut pipe)?;
    Ok(pipe.paced(bwlimit))
}

fn confirm(pipe: &mut Pipe) -> Result<()> {
    pipe.timeout(Some(CONTROL_TIMEOUT))?;
    pipe.hello()?;
    pipe.check().context("confirm data path")?;
    pipe.timeout(None)
}

pub(crate) fn serve() -> Result<()> {
    let (state, role) = setup(false)?;
    let mut connections = state.connected.into_iter();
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
                Service::Storage { bwlimit, target } => {
                    crate::s3::serve_path(pipe.paced(bwlimit), target)
                }
            }
        }
    }
}

struct Remote {
    host: NativeEndpoint,
    login: Login,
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

    fn launch(args: &Args, host: &NativeEndpoint) -> Result<Self> {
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
        let remote = spec.with_helper(
            |_| {
                let mut login = Login(
                    spec.helper_command(&["--internal-data-hop".into()])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .spawn_guarded()?,
                );
                if let Err(error) = identify(&mut login.0) {
                    // Bootstrap is only safe before setup. A later failure must
                    // never retry any part of the actual transfer.
                    login.0.stdin.take();
                    let until = Instant::now() + SETUP_TIMEOUT;
                    loop {
                        if let Some(status) = login.0.try_wait()? {
                            if crate::remote_helper::needs_install(status.code()) {
                                return Ok(None);
                            }
                            break;
                        }
                        if Instant::now() >= until
                            || crate::process::signals::operation_is_cancelled()
                        {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    return Err(error);
                }
                Ok(Some(Self {
                    login,
                    host: host.clone(),
                }))
            },
            |result| matches!(result, Ok(None)),
        )?;
        remote.context("syq data helper unavailable")
    }

    fn call(&mut self, message: CommandMessage) -> Result<Option<Address>> {
        call(&mut self.login.0, message)
    }
}

fn identify(child: &mut Child) -> Result<()> {
    check_identity(BufReader::new(until(
        child.stdout.as_mut().context("missing setup channel")?,
        Instant::now() + LOGIN_TIMEOUT,
    )))?;
    send_identity(&mut until(
        child.stdin.as_mut().context("missing setup channel")?,
        Instant::now() + CONTROL_TIMEOUT,
    ))
}

fn call(child: &mut Child, message: CommandMessage) -> Result<Option<Address>> {
    let deadline = Instant::now() + CONTROL_TIMEOUT;
    write_framed(
        &mut until(child.stdin.as_mut().unwrap(), deadline),
        &message,
        CONTROL_LIMIT,
        "data path request",
    )?;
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
    fn connect(&mut self, next: &mut Self, link: Link, args: &Args) -> Result<()> {
        let tunnel = link.transport == Transport::Ssh;
        let attempt = |from: &mut Self, to: &mut Self| -> Result<()> {
            ensure!(
                !tunnel || to.host().is_some_and(|host| host.host != "."),
                "the invoking machine must start this SSH link"
            );
            let ports = if tunnel {
                (0, 0)
            } else {
                crate::conn::parse_ports(&args.tcp_ports)?
            };
            let address = to
                .call(CommandMessage::Listen {
                    ports,
                    local: tunnel,
                })?
                .context("missing data listener")?;
            let key = Key::fresh();
            let congestion = args.tcp_congestion.clone();
            from.call(CommandMessage::Dial {
                to: address,
                tunnel: if tunnel { to.host().cloned() } else { None },
                key: key.clone(),
                congestion: congestion.clone(),
            })?;
            to.call(CommandMessage::Accept { key, congestion })?;
            from.call(CommandMessage::Confirm)?;
            Ok(())
        };
        if let Err(first) = attempt(self, next) {
            self.call(CommandMessage::Reset)?;
            next.call(CommandMessage::Reset)?;
            attempt(next, self).with_context(|| {
                format!(
                    "could not establish data link in either direction (first attempt: {first:#})"
                )
            })?;
        }
        self.call(CommandMessage::Commit(link.bwlimit))?;
        next.call(CommandMessage::Commit(link.bwlimit))?;
        Ok(())
    }
}

/// A sequence from the machine running this end of the transfer to the
/// service. The first link can use the control login itself. No fallback is
/// allowed to omit a named machine.
pub(crate) fn connect(args: &Args, hops: &[(Hop, Link)], service: Service) -> Result<Pipe> {
    let Start::Local(pipe) = establish(args, hops, service, None)? else {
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
    identify(child).with_context(|| format!("start data path on {}", host.label()))?;
    let Start::Remote(guard) = establish(args, hops, service, Some((child, host)))? else {
        unreachable!()
    };
    Ok(guard)
}

fn establish(
    args: &Args,
    hops: &[(Hop, Link)],
    service: Service,
    mut engine: Option<(&mut Child, &NativeEndpoint)>,
) -> Result<Start> {
    let mut nodes = hops
        .iter()
        .map(|(hop, _)| {
            let Hop::Server(host) = hop else {
                return Remote::here();
            };
            Remote::launch(args, host)
                .with_context(|| format!("start data helper {}", host.label()))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut local = State::default();
    let first = *hops
        .first()
        .map(|(_, link)| link)
        .context("empty data path")?;
    let mut stdio = false;
    if let Some((child, host)) = engine.as_mut() {
        Peer::Engine(child, host)
            .connect(&mut Peer::Server(&mut nodes[0]), first, args)
            .with_context(|| {
                format!(
                    "establish link between {} and {}",
                    host.label(),
                    hops[0].0.label()
                )
            })?;
    } else if first.transport == Transport::Ssh {
        stdio = true;
    } else {
        let result = Peer::Here(&mut local).connect(&mut Peer::Server(&mut nodes[0]), first, args);
        if let Err(error) = result {
            if first.transport != Transport::Auto || args.tcp_congestion.is_some() {
                return Err(error).context("establish first syq data link");
            }
            Peer::Here(&mut local).call(CommandMessage::Reset)?;
            nodes[0].call(CommandMessage::Reset)?;
            if !args.quiet {
                crate::output::diagnostic!(
                    "syq: using SSH for the link to {} (TCP setup failed: {error:#})",
                    hops[0].0.label()
                );
            }
            stdio = true;
        }
    }
    for i in 1..nodes.len() {
        let (left, right) = nodes.split_at_mut(i);
        Peer::Server(&mut left[i - 1])
            .connect(&mut Peer::Server(&mut right[0]), hops[i].1, args)
            .with_context(|| {
                format!(
                    "data link between {} and {}",
                    hops[i - 1].0.label(),
                    hops[i].0.label()
                )
            })?;
    }
    let bwlimit = match &service {
        Service::Storage { bwlimit, .. } => *bwlimit,
        _ => 0,
    };
    let key = (nodes.len() > 1).then(Key::fresh);
    let mut end = Some(Role::End {
        service,
        key: key.clone(),
    });
    for (i, node) in nodes.iter_mut().enumerate().rev() {
        node.call(CommandMessage::Run {
            role: end.take().unwrap_or(Role::Forward),
            stdio: (i == 0 && stdio).then_some(first.bwlimit),
        })?;
    }
    if let Some((child, _)) = engine {
        call(
            child,
            CommandMessage::Run {
                role: Role::Engine { key, bwlimit },
                stdio: None,
            },
        )?;
        let mut guard = super::pipe::Lifetime::default();
        guard
            .logins
            .extend(nodes.into_iter().map(|node| node.login));
        return Ok(Start::Remote(guard));
    }
    let mut pipe = if stdio {
        let child = &mut nodes[0].login.0;
        Pipe::plain(child.stdout.take().unwrap(), child.stdin.take().unwrap()).paced(first.bwlimit)
    } else {
        local.connected.pop().unwrap()
    };
    pipe.lifetime
        .logins
        .extend(nodes.into_iter().map(|node| node.login));
    if let Some(key) = key {
        pipe = pipe.encrypted(key, true);
    }
    confirm(&mut pipe)?;
    Ok(Start::Local(pipe.paced(bwlimit)))
}
