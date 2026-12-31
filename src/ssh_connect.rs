//! Opens the TCP connection for an SSH login, with Nagle's algorithm off.
//!
//! OpenSSH turns it off only once a session starts. Until then its small
//! packets wait for the server to acknowledge the ones before, which costs a
//! login more than two round trips. On a local network it waits twice for a
//! delayed acknowledgement instead, 40 ms each. No option of ssh changes
//! that, but `ProxyUseFdpass` lets a `ProxyCommand` hand ssh a socket.
//!
//! That command is this program again. It asks the syq that started ssh for a
//! connection, which syq then makes, hands it to ssh and ends: no data goes
//! through it. If syq cannot connect, it ends that ssh, which has said nothing
//! about the server yet, and starts ssh as usual to try for itself and say
//! what is wrong.
//!
//! A server counts a connection that does not log in against this machine, so
//! syq makes none before there is an ssh waiting for it.

use std::ffi::{OsStr, OsString};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::{AsFd, AsRawFd as _, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) const FLAG: &str = "--ssh-connect";

/// How long ssh may take to say how it would connect. It usually takes a few
/// milliseconds.
const CONFIGURATION: Duration = if cfg!(debug_assertions) {
    Duration::from_secs(20)
} else {
    Duration::from_millis(250)
};

/// How long looking up the host's key and addresses may take. ssh need not
/// look for the addresses again.
const LOOKUP: Duration = if cfg!(debug_assertions) {
    Duration::from_secs(20)
} else {
    Duration::from_secs(1)
};

/// How long a host has to accept the connection before ssh tries instead. A
/// first packet that is lost is sent again after a second.
const CONNECT: Duration = Duration::from_secs(2);

/// How long ssh has to ask for its connection. If its error output goes to a
/// pipe that nobody reads yet, a very verbose one could fill that before.
const REQUEST: Duration = if cfg!(debug_assertions) {
    Duration::from_secs(20)
} else {
    Duration::from_secs(5)
};

/// How often a wait looks for an interrupt, in milliseconds.
const LOOK: libc::c_int = 20;

/// How long a process may take to receive a connection. Before version 7.2, which
/// is older than what any supported macOS comes with, ssh does not say that it has.
const RECEIPT: Duration = Duration::from_secs(5);

/// ssh starts a `ProxyCommand` with this shell instead of the user's. That
/// one may print something as it starts, which would go to ssh in place of
/// the socket, may be slow to start, or may run no commands at all.
const SHELL: &str = "/bin/sh";

/// Each stands for the command of a `Match exec`: one that succeeds, and one
/// that fails.
const OUTCOMES: [&str; 2] = if cfg!(target_os = "macos") {
    ["/usr/bin/true", "/usr/bin/false"]
} else {
    ["/bin/true", "/bin/false"]
};

/// How long a route is good for. The logins that start together share it; one
/// that starts later may find another network.
const ROUTE: Duration = Duration::from_secs(1);

/// The connections for the logins that share a `SshMultiplexer`.
#[derive(Debug, Default)]
pub(crate) struct Connections {
    known: Mutex<Known>,
    /// Those that syq has made to the server, and the ones for its data.
    pub(crate) watched: std::sync::Arc<crate::conn::Watched>,
}

#[derive(Debug, Default)]
struct Known {
    /// Only ssh finds out about dead connections, as in a session of the user's.
    as_patient_as_ssh: bool,
    /// ssh had to connect for one login, so it does for the ones after it.
    left_to_ssh: bool,
    /// By the arguments of a login, whether ssh `waits_for_good`. The first
    /// login is the one that sessions join.
    asked: Vec<(Vec<OsString>, bool)>,
    recent: Vec<Direct>,
    /// Holds the socket of each offer, unless the multiplexer has a private
    /// directory for that.
    directory: Option<crate::private_broker::SignalCleanedDir>,
    offered: u64,
}

/// A login that goes straight to one of its host's addresses.
#[derive(Debug)]
struct Direct {
    /// A `Match` in ssh's configuration can depend on the remote command.
    arguments: Vec<OsString>,
    found: Instant,
    /// The whole configuration, as `ssh -G` prints it.
    config: String,
    /// Without addresses until a login needs them.
    route: Route,
}

impl Connections {
    /// For a session of the user's, which goes on for as long as with ssh.
    pub(crate) fn as_patient_as_ssh() -> Self {
        let known = Known {
            as_patient_as_ssh: true,
            ..Known::default()
        };
        Self {
            known: Mutex::new(known),
            ..Self::default()
        }
    }

    /// What ssh says it would do for `login`, a complete ssh command, if it
    /// would connect straight to one of its host's addresses.
    /// `directory` is as for `offer`.
    pub(crate) fn configuration(
        &self,
        login: &Command,
        directory: &Path,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Option<String> {
        let config = program().and_then(|program| {
            let mut known = self.known();
            let direct = known.direct(login, directory, &program, cancelled)?;
            Some(direct.config.clone())
        });
        if config.is_none() {
            self.leave_to_ssh();
        }
        config
    }

    /// The command to start instead of `login`, a complete ssh command, and
    /// the offer to `serve` it with. The command also gets
    /// `options`, which take precedence. The offer's socket goes in
    /// `directory`, if there is a private one. There is no offer if ssh has to
    /// ask about the host's key, and so to connect `by_itself`. None if ssh would
    /// do more than connect to one of the host's addresses, if anything here
    /// is unclear, or once `cancelled`. Then `login` does it all.
    pub(crate) fn offer(
        &self,
        login: &Command,
        options: &[String],
        directory: Option<&Path>,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Option<(Command, Option<Offer>)> {
        let offered = program().and_then(|program| {
            let prepared = self
                .known()
                .prepare(login, directory, &program, cancelled)?;
            let Some((mut route, socket)) = prepared else {
                let deadline = Instant::now() + CONFIGURATION;
                let waits = self.known().waits_for_good(login, deadline, cancelled);
                let options = [options, &signs_of_life(waits)].concat();
                return Some((with_options(login, &options), None));
            };
            route.as_patient_as_ssh = self.known().as_patient_as_ssh;
            let command = with_connection_from(&socket, &program, options, login)?;
            let listener =
                crate::process::with_inheritance_guard(|| UnixListener::bind(&socket)).ok()?;
            let offer = Offer {
                listener,
                socket,
                route,
            };
            Some((command, Some(offer)))
        });
        if offered.is_none() {
            self.leave_to_ssh();
        }
        offered
    }

    /// As `offer`, for a login that has arguments of its own, so that it can
    /// share no route. It does not wait for the others to find theirs.
    pub(crate) fn offer_separately(
        &self,
        login: &Command,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Option<(Command, Option<Offer>)> {
        let directory = {
            let mut known = self.known();
            if known.left_to_ssh {
                return None;
            }
            known.offered += 1;
            let name = known.offered.to_string();
            known.own_directory()?.join(name)
        };
        std::fs::create_dir(&directory).ok()?;
        let offered = Self::default().offer(login, &[], Some(&directory), cancelled);
        if offered.is_none() {
            self.leave_to_ssh();
        }
        offered
    }

    /// The host to which a login goes straight, if one does, and its addresses, if syq has
    /// looked them up.
    pub(crate) fn destination(&self) -> Option<(String, Vec<IpAddr>)> {
        let known = self.known();
        let route = &known.recent.last()?.route;
        Some((route.host.clone(), route.addresses.clone()))
    }

    /// The same host as ssh names it, and the port.
    pub(crate) fn host_and_port(&self) -> Option<(String, u16)> {
        let known = self.known();
        let route = &known.recent.last()?.route;
        Some((route.host.clone(), route.port))
    }

    /// ssh connects by itself from now on.
    pub(crate) fn leave_to_ssh(&self) {
        self.known().left_to_ssh = true;
    }

    /// The command to start instead of `login`, for which ssh connects by
    /// itself, if it has to be told to ask the server for signs of life.
    pub(crate) fn by_itself(
        &self,
        login: &Command,
        cancelled: &dyn Fn() -> bool,
    ) -> Option<(Command, Option<Offer>)> {
        let deadline = Instant::now() + CONFIGURATION;
        let waits = self.known().waits_for_good(login, deadline, cancelled);
        asking(waits, login)
    }

    /// The same for a `session` that joins a login. If the server refuses it, ssh
    /// makes a connection of its own.
    pub(crate) fn joining(&self, session: &Command) -> Option<(Command, Option<Offer>)> {
        let login = self.known().asked.first().map(|(_, waits)| *waits);
        asking(login == Some(true) && !choose(session.get_args()), session)
    }

    fn known(&self) -> std::sync::MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(|error| error.into_inner())
    }
}

/// `login` with `signs_of_life`, if it `waits` for good without them.
fn asking(waits: bool, login: &Command) -> Option<(Command, Option<Offer>)> {
    waits.then(|| (with_options(login, &signs_of_life(true)), None))
}

/// Have an ssh that would `wait` for good do over its own connection what the
/// system does over those that syq makes (`conn::ask_for_signs_of_life`).
fn signs_of_life(wait: bool) -> Vec<String> {
    let options = [
        format!("ServerAliveInterval={}", crate::conn::ASKS_EVERY.as_secs()),
        format!("ServerAliveCountMax={}", crate::conn::ASKS),
    ];
    let options = options.into_iter().filter(|_| wait);
    options.flat_map(|option| ["-o".into(), option]).collect()
}

/// A connection for one ssh, made when that asks for it. Only this user's
/// processes can reach the socket.
pub(crate) struct Offer {
    listener: UnixListener,
    socket: PathBuf,
    route: Route,
}

impl Drop for Offer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
    }
}

impl Offer {
    /// Wait until the ssh whose standard output is `output` asks for its
    /// connection, connect, and hand it over. Returns it as well, for the caller to
    /// drop when that ssh ends. If this is None, that ssh has ended or `end` has
    /// ended it, and there is no connection.
    pub(crate) fn serve(
        self,
        output: &impl AsFd,
        cancelled: &dyn Fn() -> bool,
        end: impl FnOnce(),
    ) -> Option<TcpStream> {
        // ssh sends no output before it has logged in, only its end.
        let mut ended = || cancelled() || wait(output.as_fd().as_raw_fd(), libc::POLLIN, 0);
        let asking = self.request(&mut ended);
        let served = self.hand_over(asking.as_ref(), &mut ended);
        if served.is_none() {
            // Before `asking` closes, on which ssh would complain.
            end();
        }
        served
    }

    /// The connection of the process that asks. None if ssh has `ended` before.
    fn request(&self, ended: &mut dyn FnMut() -> bool) -> Option<UnixStream> {
        while !wait(self.listener.as_raw_fd(), libc::POLLIN, LOOK) {
            if ended() {
                return None;
            }
        }
        let accepted = crate::process::with_inheritance_guard(|| self.listener.accept());
        accepted.ok().map(|(asking, _)| asking)
    }

    /// Connect for the process that asks, unless ssh has `ended`.
    fn hand_over(
        &self,
        asking: Option<&UnixStream>,
        ended: &mut dyn FnMut() -> bool,
    ) -> Option<TcpStream> {
        let asking = asking?;
        let connection = self.route.connect(ended)?;
        hand_to(asking.as_raw_fd(), &[0], &connection, ended).then_some(connection)
    }
}

/// Send `connection` to the process at the other end of `socket`, and keep it open
/// here until that has it, and so closes its end, or ssh has `ended`. While a
/// connection is on its way and no process has it open, macOS may shut it down when
/// any program closes a Unix socket.
fn hand_to(
    socket: RawFd,
    payload: &[u8],
    connection: &impl AsFd,
    ended: &mut dyn FnMut() -> bool,
) -> bool {
    let descriptors = [connection.as_fd().as_raw_fd()];
    let sent = crate::descriptor_broker::send_message(socket, payload, &descriptors).is_ok();
    if sent && cfg!(target_os = "macos") {
        wait_for_receipt(socket, ended);
    }
    sent
}

fn wait_for_receipt(socket: RawFd, ended: &mut dyn FnMut() -> bool) {
    let deadline = Instant::now() + RECEIPT;
    while !wait(socket, libc::POLLIN, LOOK) && !ended() && Instant::now() < deadline {}
}

/// Wait up to `milliseconds` until `descriptor` is ready for `events`.
fn wait(descriptor: RawFd, events: libc::c_short, milliseconds: libc::c_int) -> bool {
    let mut waiting = libc::pollfd {
        fd: descriptor,
        events,
        revents: 0,
    };
    unsafe { libc::poll(&mut waiting, 1, milliseconds) > 0 }
}

/// An ssh that logs in, however it was started.
pub(crate) trait Ssh {
    fn has_ended(&mut self) -> bool;
    /// How it ended. Kill it if it has not.
    fn end(&mut self) -> Option<ExitStatus>;
}

/// Whether an ssh that ended like this without a connection of its own must
/// not start again. A signal ended it, which may be ending syq as well, or it
/// ran its command over a connection that was there already.
pub(crate) fn is_over(status: ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt as _;
    const FAILED: i32 = 255;
    match status.code() {
        Some(code) => code != FAILED,
        None => status.signal() != Some(libc::SIGKILL),
    }
}

impl Ssh for std::process::Child {
    fn has_ended(&mut self) -> bool {
        !matches!(self.try_wait(), Ok(None))
    }

    fn end(&mut self) -> Option<ExitStatus> {
        let _ = self.kill();
        // Waiting closes its input, which the caller may still expect.
        let input = self.stdin.take();
        let ended = self.wait().ok();
        self.stdin = input;
        ended
    }
}

impl Ssh for crate::process_group::ProcessGroup {
    fn has_ended(&mut self) -> bool {
        !matches!(self.poll(), Ok(None))
    }

    fn end(&mut self) -> Option<ExitStatus> {
        self.close().ok()
    }
}

impl Connections {
    /// As `offer`, for a `login` that joins the master at `control` if that is
    /// there. None if it is, and otherwise `login` is to become it.
    pub(crate) fn offer_to_master(
        &self,
        login: &Command,
        control: &Path,
        directory: Option<&Path>,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Option<(Command, Option<Offer>)> {
        use std::io::ErrorKind::{ConnectionRefused, NotFound};
        // None if a master may be there, and whether a socket is.
        let abandoned = || match crate::persistence::connect_without_waiting(control) {
            Err(error) if error.kind() == NotFound => Some(false),
            Err(error) if error.kind() == ConnectionRefused => Some(true),
            _ => None,
        };
        abandoned()?;
        // Unlike with `auto`, ssh is then certain to ask for a connection.
        let master = with_options(login, &["-o".into(), "ControlMaster=yes".into()]);
        let (master, offer) = self.offer(&master, &[], directory, cancelled)?;
        // Without one, `login` does as well.
        let offer = offer?;
        // Another command may have become the master meanwhile. With `auto`,
        // ssh would remove the socket of one that is gone.
        if abandoned()? {
            let _ = std::fs::remove_file(control);
        }
        Some((master, Some(offer)))
    }

    /// Start `login`, or the command that `offer` returned for it, which this
    /// then serves. `start` starts a command after it has set what is no
    /// argument, such as where its output goes. It does so again for `login`
    /// if the first ssh failed without a connection, unless a signal or this
    /// process ended that. While a signal is ending syq, it starts nothing.
    pub(crate) fn start<S: Ssh, E>(
        &self,
        offered: Option<(Command, Option<Offer>)>,
        login: &mut Command,
        cancelled: &dyn Fn() -> bool,
        mut start: impl FnMut(&mut Command) -> Result<S, E>,
    ) -> Result<S, E> {
        crate::process::termination::wait_if_terminating();
        if let Some((mut command, offer)) = offered {
            let mut ssh = start(&mut command)?;
            let Some(offer) = offer else {
                return Ok(ssh);
            };
            let deadline = Instant::now() + REQUEST;
            let mut ended = || cancelled() || ssh.has_ended();
            let asking = offer.request(&mut || ended() || Instant::now() >= deadline);
            if let Some(connection) = offer.hand_over(asking.as_ref(), &mut ended) {
                self.watched.hold(connection);
                return Ok(ssh);
            }
            let status = ssh.end();
            // Not before, or ssh would complain.
            drop(asking);
            crate::process::termination::wait_if_terminating();
            if cancelled() || status.is_some_and(is_over) {
                return Ok(ssh);
            }
            self.leave_to_ssh();
            if let Some((mut command, _)) = self.by_itself(login, cancelled) {
                return start(&mut command);
            }
        }
        start(login)
    }
}

impl Known {
    fn own_directory(&mut self) -> Option<&Path> {
        if self.directory.is_none() {
            self.directory = crate::conn::private_ssh_directory(&std::env::temp_dir()).ok();
        }
        self.directory.as_ref().map(|own| own.path())
    }

    /// The route for `login`, and a path for the socket to fetch it from. Only
    /// None inside if ssh has to ask about the host's key. The answer may save
    /// that for the next login.
    fn prepare(
        &mut self,
        login: &Command,
        directory: Option<&Path>,
        program: &str,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Option<Option<(Route, PathBuf)>> {
        if self.left_to_ssh {
            return None;
        }
        let directory = match directory {
            Some(directory) => directory.to_owned(),
            None => self.own_directory()?.to_owned(),
        };
        let direct = self.direct(login, &directory, program, cancelled)?;
        if direct.route.addresses.is_empty() && direct.route.look_up(cancelled).is_none() {
            return direct.route.key_name.is_some().then_some(None);
        }
        let route = direct.route.clone();
        self.offered += 1;
        Some(Some((route, directory.join(self.offered.to_string()))))
    }

    fn direct(
        &mut self,
        login: &Command,
        directory: &Path,
        program: &str,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Option<&mut Direct> {
        if self.left_to_ssh {
            return None;
        }
        self.recent.retain(|login| login.found.elapsed() < ROUTE);
        let arguments: Vec<OsString> = login.get_args().map(OsString::from).collect();
        let known = self
            .recent
            .iter()
            .position(|login| login.arguments == arguments);
        let index = match known {
            Some(index) => index,
            None => {
                if !is_openssh(login.get_program()) || !Path::new(SHELL).exists() {
                    return None;
                }
                let connected = with_connection_from(&directory.join("0"), program, &[], login)?;
                let deadline = Instant::now() + CONFIGURATION;
                let answer = configuration(login, &connected, deadline, cancelled);
                match &answer {
                    Some((config, _)) => self.note(&arguments, || waits_for_good(config)),
                    None => self.waits_for_good(login, deadline, cancelled),
                };
                let (config, _) = answer.filter(|(_, same)| *same)?;
                self.recent.push(Direct {
                    arguments,
                    found: Instant::now(),
                    route: Route::direct(&config)?,
                    config,
                });
                self.recent.len() - 1
            }
        };
        self.recent.get_mut(index)
    }

    /// Whether ssh `waits_for_good` if it connects by itself for `login`. No if it
    /// does not say so by the `deadline`.
    fn waits_for_good(
        &mut self,
        login: &Command,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> bool {
        let mut asked = self.asked.iter();
        if let Some((_, waits)) = asked.find(|(same, _)| login.get_args().eq(same)) {
            return *waits;
        }
        let arguments: Vec<_> = login.get_args().map(OsString::from).collect();
        // Only the login itself runs the command of a `Match exec`, as for a
        // `configuration`. The user may have chosen something for one outcome.
        let waits = |outcome: &&str| {
            ask(login, outcome, deadline, cancelled).is_some_and(|config| waits_for_good(&config))
        };
        let waits = || is_openssh(login.get_program()) && OUTCOMES.iter().all(waits);
        self.note(&arguments, waits)
    }

    /// Note whether ssh `waits` for good for a login with these `arguments`, unless
    /// that is as it should be or they `choose`.
    fn note(&mut self, arguments: &[OsString], waits: impl FnOnce() -> bool) -> bool {
        let chosen = choose(arguments.iter().map(|argument| &**argument));
        let waits = !self.as_patient_as_ssh && !chosen && waits();
        match self.asked.iter_mut().find(|(same, _)| same == arguments) {
            Some((_, known)) => *known = waits,
            None => self.asked.push((arguments.to_vec(), waits)),
        }
        waits
    }
}

/// Whether the `arguments` of a login set one of the options `ServerAlive…`, even
/// if only to what is usual anyway. Such a login is left alone. The option's name
/// comes first, after `-o` or `-o=` or in the argument that follows, and may be in
/// quotes. Elsewhere it can be part of a `ProxyCommand`, which is about another
/// connection.
fn choose<'a>(arguments: impl Iterator<Item = &'a OsStr>) -> bool {
    let mut options = arguments.take_while(|argument| *argument != "--");
    options.any(|argument| {
        let argument = argument.to_string_lossy().to_ascii_lowercase();
        let flags = argument.strip_prefix('-');
        let option = flags.and_then(|flags| Some(flags.split_once('o')?.1));
        let option = option.unwrap_or(&argument);
        let name = option.trim_start_matches([' ', '\t', '=', '"']);
        name.starts_with("serveralive")
    })
}

/// Whether ssh waits for good, or for hours, when a connection of its own dies.
/// Unless it is told to ask the server, only the system finds out, after two
/// hours, and only about the next host, which can be one on the way.
fn waits_for_good(config: &str) -> bool {
    let is = |name, values: &[&str]| {
        crate::ssh_config::value(config, name).is_some_and(|value| values.contains(&value))
    };
    is("serveraliveinterval", &["0"])
        && is("serveralivecountmax", &["3"])
        && is("tcpkeepalive", &["yes", "true"])
}

/// `login` with `options` before its own. ssh keeps the first value that it is
/// given for an option.
fn with_options(login: &Command, options: &[String]) -> Command {
    let mut command = Command::new(login.get_program());
    command.args(options).args(login.get_args());
    for (name, value) in login.get_envs() {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    if let Some(directory) = login.get_current_dir() {
        command.current_dir(directory);
    }
    command
}

/// `login` with `options`, fetching its connection from `socket`.
fn with_connection_from(
    socket: &Path,
    program: &str,
    options: &[String],
    login: &Command,
) -> Option<Command> {
    let socket = socket.to_str().filter(|path| plain(path))?;
    let mut first = [
        "-o".to_owned(),
        "ProxyUseFdpass=yes".to_owned(),
        "-o".to_owned(),
        format!("ProxyCommand={program} {FLAG} {socket}"),
    ]
    .to_vec();
    first.extend_from_slice(options);
    let mut command = with_options(login, &first);
    command.env("SHELL", SHELL);
    Some(command)
}

/// `syq --ssh-connect SOCKET`: ask for the connection offered there, and send
/// it to ssh over standard output. False if there is none: whoever offered it
/// has ended ssh then, or is gone.
pub(crate) fn run(argv: &[OsString]) -> bool {
    let [socket] = argv else {
        return false;
    };
    // This closes the socket, by which syq sees that the connection is here.
    let connection = UnixStream::connect(socket)
        .and_then(|syq| crate::descriptor_broker::receive_message(&syq, 1));
    // If ssh ends, that closes its end of the other socket.
    let mut ended = || false;
    connection.is_ok_and(|(payload, connection)| {
        connection.len() == 1 && hand_to(1, &payload, &connection[0], &mut ended)
    })
}

/// What ssh says it would do for `command`.
fn ask(
    command: &Command,
    shell: &str,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> Option<String> {
    let mut question = with_options(command, &[]);
    question.env("SHELL", shell);
    crate::ssh_config::SshConfig::for_command(
        &question,
        "a login",
        // An interrupt must not look like an answer (`answer`).
        crate::ssh_config::Group::Own,
        deadline,
        cancelled,
    )
    .ok()
    .map(|config| config.text().to_owned())
}

/// What ssh says it would do for `login`, and whether it says that it would
/// do the same for `connected`, apart from where the connection comes from.
/// That finds options that exclude each other.
fn configuration(
    login: &Command,
    connected: &Command,
    deadline: Instant,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Option<(String, bool)> {
    // ssh fails when it needs one of these shells for a `Match exec`. Such a
    // command may depend on the user's shell, be slow, or try the server with
    // a connection that does not log in, so ssh alone runs it. A setting that
    // contains the shell's path differs between the two.
    let (login, connected) = std::thread::scope(|scope| {
        let connected = std::thread::Builder::new()
            .spawn_scoped(scope, || {
                ask(connected, "/dev/null/none", deadline, cancelled)
            })
            .ok()?;
        let login = ask(login, "/dev/null", deadline, cancelled);
        Some((login, connected.join().ok()?))
    })?;
    let login = login?;
    let same = connected.is_some_and(|connected| {
        let value = |name| crate::ssh_config::value(&connected, name);
        let used = value("proxycommand").is_some_and(|command| command.contains(FLAG))
            && matches!(value("proxyusefdpass"), Some("yes" | "true"));
        used && apart_from_proxy(&login).eq(apart_from_proxy(&connected))
    });
    Some((login, same))
}

fn apart_from_proxy(config: &str) -> impl Iterator<Item = &str> {
    config.lines().filter(|line| !line.starts_with("proxy"))
}

/// The path of this program, unless something replaced it since it started.
fn program() -> Option<String> {
    #[cfg(target_os = "macos")]
    let program = crate::process::self_command()
        .ok()?
        .get_program()
        .to_owned();
    // Linux marks a path that names another file or none by now.
    #[cfg(not(target_os = "macos"))]
    let program = std::env::current_exe().ok()?.into_os_string();
    program.into_string().ok().filter(|path| plain(path))
}

/// Whether `program` is OpenSSH itself. A script or another program under its
/// name can take connections elsewhere, for instance through a proxy.
pub(crate) fn is_openssh(program: &OsStr) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_SSH_SCRIPT").is_some() {
        return true;
    }
    let path = if Path::new(program).components().count() > 1 {
        Some(program.into())
    } else {
        std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .map(|directory| directory.join(program))
                .find(|path| path.is_file())
        })
    };
    // The name it gives itself in its version.
    const NAME: &[u8] = b"OpenSSH_";
    path.and_then(|path: PathBuf| std::fs::read(path).ok())
        .is_some_and(|program| {
            !program.starts_with(b"#!") && program.windows(NAME.len()).any(|text| text == NAME)
        })
}

/// Whether a line of ssh's configuration may send `SHELL` to the server.
fn sends_shell(line: &str) -> bool {
    line.strip_prefix("sendenv ").is_some_and(|pattern| {
        let start = pattern.split(['*', '?']).next();
        start.is_some_and(|start| "SHELL".starts_with(start))
    })
}

/// Neither a shell nor ssh's own `%` expansion changes such text.
fn plain(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with('-')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._:+,-".contains(&byte))
}

/// A connection that ssh would make straight to one of a host's addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Route {
    host: String,
    port: u16,
    /// What ssh looks the host's key up by before it asks the user about it,
    /// and where. None if it does not ask.
    key_name: Option<String>,
    key_files: Vec<PathBuf>,
    ipv4: bool,
    ipv6: bool,
    timeout: Duration,
    keepalive: bool,
    as_patient_as_ssh: bool,
    /// In the order ssh would try them.
    addresses: Vec<IpAddr>,
}

impl Route {
    /// The route in `config`, as `ssh -G` prints it, without addresses yet.
    fn direct(config: &str) -> Option<Self> {
        // A program preloaded into ssh, such as proxychains, may take its
        // connections elsewhere. A statically linked syq would not notice.
        if ["LD_PRELOAD", "DYLD_INSERT_LIBRARIES"]
            .iter()
            .any(|name| std::env::var_os(name).is_some())
        {
            return None;
        }
        let value = |name| crate::ssh_config::value(config, name);
        let none = |name| value(name).is_none_or(|value| value == "none");
        // ssh prints some of its switches as true or false.
        let switch = |name| match value(name)? {
            "yes" | "true" => Some(true),
            "no" | "false" => Some(false),
            _ => None,
        };
        // These are all the places where OpenSSH connects in another way, or
        // does something else with a `ProxyCommand` than without one.
        let direct = none("proxycommand")
            && none("proxyjump")
            && value("bindaddress").is_none()
            && value("bindinterface").is_none()
            && value("connectionattempts")? == "1"
            && !switch("canonicalizehostname")?
            && !switch("checkhostip")?
            && !switch("nohostauthenticationforlocalhost")?
            // Not every build of ssh has these. With the second one, which is
            // Apple's, it would not check who the server is.
            && switch("gssapitrustdns") != Some(true)
            && matches!(value("nohostauthenticationforproxycommand"), None | Some("no" | "false"))
            // ssh would use a connection it finds there and not this one.
            && (none("controlpath") || switch("controlmaster") == Some(true))
            // These depend on the shell, which is `SHELL` for this login.
            && !switch("permitlocalcommand")?
            && !config.contains("${SHELL}")
            && !config.lines().any(sends_shell);
        if !direct {
            return None;
        }
        let (ipv4, ipv6) = match value("addressfamily")? {
            "any" => (true, true),
            "inet" => (true, false),
            "inet6" => (false, true),
            _ => return None,
        };
        let host = value("hostname")?;
        // For a host it does not know, ssh asks the user, and names the
        // address only of a connection it made.
        let asks = !matches!(
            value("stricthostkeychecking")?,
            "yes" | "true" | "no" | "false" | "off" | "accept-new"
        );
        let port = value("port")?.parse().ok()?;
        plain(host).then_some(Self {
            host: host.to_owned(),
            key_name: asks.then(|| match (value("hostkeyalias"), port) {
                (Some(alias), _) => alias.to_owned(),
                (None, 22) => host.to_owned(),
                (None, port) => format!("[{host}]:{port}"),
            }),
            key_files: ["userknownhostsfile", "globalknownhostsfile"]
                .iter()
                .filter_map(|name| value(name))
                .flat_map(|files| files.split(' ').map(PathBuf::from))
                .collect(),
            port,
            ipv4,
            ipv6,
            timeout: match value("connecttimeout")? {
                "none" | "0" => CONNECT,
                seconds => CONNECT.min(Duration::from_secs(seconds.parse().ok()?)),
            },
            keepalive: switch("tcpkeepalive")?,
            as_patient_as_ssh: false,
            addresses: Vec::new(),
        })
    }

    /// Find the host's addresses. None if there are none, or if ssh would ask
    /// about its key. Only then `key_name` is left.
    fn look_up(&mut self, cancelled: &dyn Fn() -> bool) -> Option<()> {
        let deadline = Instant::now() + LOOKUP;
        if let Some(name) = &self.key_name {
            let found = |file: &PathBuf| {
                file.exists()
                    && answer(
                        Command::new("ssh-keygen")
                            .args(["-F", name, "-f"])
                            .arg(file),
                        deadline,
                        cancelled,
                    )
                    .is_some_and(|found| {
                        // Comments, and markers such as `@cert-authority`:
                        // ssh may still ask about a host's own key then.
                        found
                            .lines()
                            .any(|line| !line.trim_start().starts_with(['#', '@']))
                    })
            };
            let found = self.key_files.iter().any(found);
            if found || cancelled() || Instant::now() >= deadline {
                self.key_name = None;
            }
            if !found {
                return None;
            }
        }
        self.resolve(|host, only_ipv4| look_up(host, only_ipv4, deadline, cancelled))
    }

    fn resolve(&mut self, lookup: impl FnOnce(&str, bool) -> Option<Vec<IpAddr>>) -> Option<()> {
        self.addresses = match self.host.parse() {
            Ok(address) => vec![address],
            // The system may leave out an address family that it has only on
            // its loopback interface, or answer with the other one's address.
            Err(_) => lookup(&self.host, !self.ipv6)
                .filter(|addresses| !addresses.iter().any(IpAddr::is_loopback))?,
        };
        let (ipv4, ipv6) = (self.ipv4, self.ipv6);
        self.addresses
            .retain(|address| if address.is_ipv4() { ipv4 } else { ipv6 });
        (!self.addresses.is_empty()).then_some(())
    }

    fn connect(&self, ended: &mut dyn FnMut() -> bool) -> Option<TcpStream> {
        let deadline = Instant::now() + self.timeout;
        self.addresses.iter().find_map(|&address| {
            let address = SocketAddr::new(address, self.port);
            let connection = connect(&address, deadline, ended)?;
            // As in ssh, the connection is good without these.
            let _ = connection.set_nodelay(true);
            if self.keepalive && !self.as_patient_as_ssh {
                crate::conn::ask_for_signs_of_life(&connection);
            } else if self.keepalive {
                let _ = socket2::SockRef::from(&connection).set_keepalive(true);
            }
            Some(connection)
        })
    }
}

/// Connect until `deadline`, or until ssh has `ended`: a host that does not
/// answer must not hold up an interrupt.
fn connect(
    address: &SocketAddr,
    deadline: Instant,
    ended: &mut dyn FnMut() -> bool,
) -> Option<TcpStream> {
    let mut over = || ended() || Instant::now() >= deadline;
    if over() {
        return None;
    }
    let socket = crate::process::with_inheritance_guard(|| {
        let domain = socket2::Domain::for_address(*address);
        socket2::Socket::new(domain, socket2::Type::STREAM, None)
    })
    .ok()?;
    socket.set_nonblocking(true).ok()?;
    if let Err(error) = socket.connect(&(*address).into()) {
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return None;
        }
        while !wait(socket.as_raw_fd(), libc::POLLOUT, LOOK) {
            if over() {
                return None;
            }
        }
        if !matches!(socket.take_error(), Ok(None)) {
            return None;
        }
    }
    socket.set_nonblocking(false).ok()?;
    Some(socket.into())
}

/// What `command` prints, if it succeeds. It runs in a group of its own: an
/// interrupt that ended it, and not yet syq, would look like a failed lookup,
/// after which syq starts ssh.
fn answer(
    command: &mut Command,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> Option<String> {
    let output = crate::process::capture_output_bounded(
        "a lookup before an SSH login",
        command.stdin(std::process::Stdio::null()),
        deadline,
        cancelled,
        1024 * 1024,
    )
    .ok()?;
    output.status.success().then_some(())?;
    String::from_utf8(output.stdout).ok()
}

/// Ask the system's own resolver. A statically linked syq knows only DNS and
/// /etc/hosts, while ssh also finds names through the system's NSS modules,
/// such as `.local` ones.
#[cfg(target_os = "linux")]
fn look_up(
    host: &str,
    only_ipv4: bool,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> Option<Vec<IpAddr>> {
    // Broken IPv6 name service can be why there is only IPv4.
    let database = if only_ipv4 { "ahostsv4" } else { "ahosts" };
    let mut command = Command::new("getent");
    parse_getent(&answer(
        command.args([database, host]),
        deadline,
        cancelled,
    )?)
}

/// One line for each address and socket type. An address that needs a zone,
/// as link-local ones do, is left to ssh.
#[cfg(any(target_os = "linux", test))]
fn parse_getent(output: &str) -> Option<Vec<IpAddr>> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let address = fields.next()?;
            (fields.next()? == "STREAM").then(|| address.parse().ok())
        })
        .collect()
}

#[cfg(not(target_os = "linux"))]
fn look_up(
    host: &str,
    _only_ipv4: bool,
    deadline: Instant,
    _cancelled: &dyn Fn() -> bool,
) -> Option<Vec<IpAddr>> {
    use std::net::ToSocketAddrs as _;
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    let host = host.to_owned();
    // The lookup has no time limit of its own.
    std::thread::Builder::new()
        .spawn(move || {
            let _ = send.send((host.as_str(), 0).to_socket_addrs().map(|addresses| {
                addresses
                    .map(|address| match address {
                        SocketAddr::V6(address) if address.scope_id() != 0 => None,
                        address => Some(address.ip()),
                    })
                    .collect()
            }));
        })
        .ok()?;
    receive
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()?
        .ok()?
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIRECT: &str = "host box
user alice
hostname box.example
port 2200
addressfamily any
canonicalizehostname false
checkhostip no
controlmaster false
controlpath none
nohostauthenticationforlocalhost no
permitlocalcommand no
stricthostkeychecking ask
tcpkeepalive true
connectionattempts 1
connecttimeout none
userknownhostsfile /home/alice/.ssh/known_hosts /home/alice/.ssh/known_hosts2
globalknownhostsfile /etc/ssh/ssh_known_hosts
";

    fn with(line: &str) -> String {
        let name = line.split(' ').next().unwrap();
        let mut config: String = DIRECT
            .lines()
            .filter(|line| line.split(' ').next() != Some(name))
            .map(|line| format!("{line}\n"))
            .collect();
        config.push_str(line);
        config
    }

    /// A process that is stopped before it receives its connection would hold up
    /// syq, even while a signal ends that.
    #[test]
    fn nobody_waits_for_a_receipt_once_ssh_has_ended() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let started = Instant::now();
        let mut looks = 0;
        wait_for_receipt(ours.as_raw_fd(), &mut || {
            looks += 1;
            looks == 3
        });
        assert_eq!(looks, 3);
        assert!(started.elapsed() < RECEIPT);
        drop(theirs);
        wait_for_receipt(ours.as_raw_fd(), &mut || panic!("it is received"));
    }

    #[test]
    fn a_direct_connection_keeps_its_settings() {
        let route = Route::direct(DIRECT).unwrap();
        assert_eq!(
            route,
            Route {
                host: "box.example".into(),
                port: 2200,
                key_name: Some("[box.example]:2200".into()),
                key_files: [
                    "/home/alice/.ssh/known_hosts",
                    "/home/alice/.ssh/known_hosts2",
                    "/etc/ssh/ssh_known_hosts"
                ]
                .map(PathBuf::from)
                .into(),
                ipv4: true,
                ipv6: true,
                timeout: CONNECT,
                keepalive: true,
                as_patient_as_ssh: false,
                addresses: Vec::new(),
            }
        );
        // Older and newer ssh print switches differently.
        assert_eq!(Route::direct(&with("tcpkeepalive yes")), Some(route));
        let route = |line: &str| Route::direct(&with(line)).unwrap();
        assert!(!route("tcpkeepalive no").keepalive);
        assert_eq!(route("connecttimeout 1").timeout, Duration::from_secs(1));
        assert_eq!(route("connecttimeout 90").timeout, CONNECT);
        assert_eq!(route("connecttimeout 0").timeout, CONNECT);
        assert!(!route("addressfamily inet").ipv6);
        assert!(!route("addressfamily inet6").ipv4);
        assert_eq!(route("port 22").key_name.as_deref(), Some("box.example"));
        assert_eq!(
            route("hostkeyalias vault").key_name.as_deref(),
            Some("vault")
        );
        for never_asks in ["true", "accept-new", "false"] {
            let line = format!("stricthostkeychecking {never_asks}");
            assert_eq!(route(&line).key_name, None);
        }
        route("proxyjump none");
        route("sendenv LC_*");
        route("nohostauthenticationforproxycommand no");
        // The master of a private directory always makes a new connection.
        let master = format!("{}\ncontrolmaster true", with("controlpath /tmp/s"))
            .replace("controlmaster false\n", "");
        assert!(Route::direct(&master).is_some());
    }

    #[test]
    fn what_only_ssh_does_is_left_to_ssh() {
        for line in [
            "proxycommand nc %h %p",
            "proxyjump bastion",
            "bindaddress 10.0.0.2",
            "bindaddress none",
            "bindinterface wg0",
            "canonicalizehostname yes",
            "canonicalizehostname always",
            "checkhostip yes",
            "controlpath /home/alice/.ssh/shared",
            "gssapitrustdns yes",
            "identityfile ~/.ssh/${SHELL}",
            "sendenv SHELL",
            "sendenv S*",
            "sendenv *",
            "nohostauthenticationforlocalhost yes",
            "nohostauthenticationforproxycommand yes",
            "nohostauthenticationforproxycommand true",
            "nohostauthenticationforproxycommand ask",
            "permitlocalcommand yes",
            "connectionattempts 3",
            "connecttimeout soon",
            "addressfamily unix",
            "hostname $(reboot)",
            "hostname fe80::1%eth0",
            "hostname -v",
            "hostname ",
            "hostname box ",
            "tcpkeepalive perhaps",
        ] {
            assert_eq!(Route::direct(&with(line)), None, "{line}");
        }
        assert_eq!(Route::direct(""), None);
    }

    #[test]
    fn only_openssh_itself_is_given_a_connection() {
        let directory = crate::test_support::tempdir().unwrap();
        let path = directory.path().join("ssh");
        let is = |contents: &[u8]| {
            std::fs::write(&path, contents).unwrap();
            is_openssh(path.as_os_str())
        };
        assert!(is(b"\x7fELF\x02\x01 OpenSSH_10.0p2\0"));
        assert!(!is(b"\x7fELF\x02\x01 a launcher\0"));
        assert!(!is(
            b"#!/bin/sh\n# for OpenSSH_10.0\nexec proxychains ssh \"$@\"\n"
        ));
        std::fs::remove_file(&path).unwrap();
        assert!(!is_openssh(path.as_os_str()));
    }

    #[test]
    fn the_systems_addresses_keep_their_order() {
        assert_eq!(
            parse_getent("2001:db8::7     STREAM box\n2001:db8::7     DGRAM\n10.0.0.7        STREAM\n10.0.0.7        RAW\n"),
            Some(vec!["2001:db8::7".parse().unwrap(), "10.0.0.7".parse().unwrap()])
        );
        assert_eq!(
            parse_getent("fe80::1%eth0 STREAM box\n10.0.0.7 STREAM\n"),
            None
        );
    }

    #[test]
    fn a_name_syq_may_not_know_as_ssh_does_is_left_to_ssh() {
        let find = |line: &str, host: &str| {
            let mut route = Route::direct(&with(line)).unwrap();
            route.host = host.into();
            route
                .resolve(|name, _| match name {
                    "no-such-host.invalid" => None,
                    "localhost" => Some(vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]),
                    _ => panic!("unexpected lookup for {name}"),
                })
                .map(|()| route.addresses)
        };
        assert_eq!(find("addressfamily any", "no-such-host.invalid"), None);
        assert_eq!(find("addressfamily any", "localhost"), None);
        assert_eq!(
            find("addressfamily any", "127.0.0.1"),
            Some(vec!["127.0.0.1".parse().unwrap()])
        );
        assert_eq!(find("addressfamily inet6", "127.0.0.1"), None);
    }

    /// Otherwise an interrupt would have no effect until the time is up.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_host_that_does_not_answer_does_not_hold_up_an_interrupt() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        // Nobody accepts, so with a short queue later attempts get no answer.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        let soon = || Instant::now() + Duration::from_millis(300);
        let queued: Vec<_> =
            std::iter::from_fn(|| connect(&address, soon(), &mut || false)).collect();
        assert!(!queued.is_empty());
        let asked = std::cell::Cell::new(0);
        let mut interrupted = || asked.replace(asked.get() + 1) == 3;
        let started = Instant::now();
        let deadline = started + Duration::from_secs(600);
        assert!(connect(&address, deadline, &mut interrupted).is_none());
        assert!(started.elapsed() < Duration::from_secs(60));
        // The time that another address took counts as well.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        assert!(connect(&address, Instant::now(), &mut || false).is_none());
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    }

    #[test]
    fn the_next_address_is_tried_after_a_refusal() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut route = Route::direct(DIRECT).unwrap();
        route.port = listener.local_addr().unwrap().port();
        route.addresses = vec!["::1".parse().unwrap(), "127.0.0.1".parse().unwrap()];
        let connection = route.connect(&mut || false).unwrap();
        assert_eq!(
            connection.peer_addr().unwrap(),
            listener.local_addr().unwrap()
        );
        assert!(connection.nodelay().unwrap());
        let asks_after = |connection: &TcpStream| {
            let socket = socket2::SockRef::from(connection);
            let asks = socket.keepalive().unwrap();
            asks.then(|| socket.tcp_keepalive_time().unwrap())
        };
        assert_eq!(asks_after(&connection), Some(crate::conn::QUIET_FOR));
        route.as_patient_as_ssh = true;
        let connection = route.connect(&mut || false).unwrap();
        let untouched = TcpStream::connect(connection.peer_addr().unwrap()).unwrap();
        let usual = socket2::SockRef::from(&untouched).tcp_keepalive_time();
        assert_eq!(asks_after(&connection), Some(usual.unwrap()));
        route.keepalive = false;
        let connection = route.connect(&mut || false).unwrap();
        assert_eq!(asks_after(&connection), None);
        drop(listener);
        assert!(route.connect(&mut || false).is_none());
    }
}
