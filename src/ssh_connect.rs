//! Opens the TCP connection for an SSH login, with Nagle's algorithm off.
//!
//! OpenSSH turns it off only once a session starts. Until then its small
//! packets wait for the server to acknowledge the ones before, which costs a
//! login more than two round trips. On a local network it waits twice for a
//! delayed acknowledgement instead, 40 ms each. No option of ssh changes
//! that, but `ProxyUseFdpass` lets a `ProxyCommand` hand ssh a socket.
//!
//! So syq connects first, and then starts ssh with a command that runs this
//! program again to fetch the socket. That one ends at once: no data goes
//! through it. When syq cannot connect, it starts ssh as usual, which tries
//! for itself and says what is wrong.

use std::ffi::{OsStr, OsString};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::AsRawFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) const FLAG: &str = "--ssh-connect";

/// How long ssh may take to say how it would connect. It usually takes a few
/// milliseconds. With a slow configuration, the first login starts this much
/// later.
const CONFIGURATION: Duration = if cfg!(debug_assertions) {
    Duration::from_secs(20)
} else {
    Duration::from_millis(250)
};

/// How long looking up the host's key and addresses may take. ssh need not
/// look for the addresses again.
const LOOKUP: Duration = Duration::from_secs(2);

/// How long a host has to accept the connection before ssh tries instead. A
/// first packet that is lost is sent again after a second.
const CONNECT: Duration = Duration::from_secs(2);

/// How long a connection waits for the ssh it is for to fetch it, which takes
/// milliseconds unless this machine is overloaded.
const FETCH: Duration = Duration::from_secs(20);

/// ssh starts a `ProxyCommand` with this shell instead of the user's. That
/// one may print something as it starts, which would go to ssh in place of
/// the socket, may be slow to start, or may run no commands at all.
const SHELL: &str = "/bin/sh";

/// How long a route is good for. The logins that start together share it; one
/// that starts later in a long copy may find another network.
const ROUTE: Duration = Duration::from_secs(5);

/// The connections for the logins that share a `SshMultiplexer`.
#[derive(Debug, Default)]
pub(crate) struct Connections(Mutex<Known>);

#[derive(Debug, Default)]
struct Known {
    /// ssh had to connect for one login, so it does for the ones after it.
    left_to_ssh: bool,
    /// An ssh has fetched its connection, so later ones can too.
    proven: bool,
    /// The recent routes, with the arguments of the login each is for. A
    /// `Match` in ssh's configuration can depend on the remote command.
    routes: Vec<(Vec<OsString>, Instant, Route)>,
    /// Holds a socket for each connection until ssh has fetched it.
    directory: Option<crate::private_broker::SignalCleanedDir>,
    offered: u64,
}

impl Connections {
    /// Connect for `login`, a complete ssh command for `host`. The command
    /// that uses the connection must start at once: a server counts a
    /// connection that does not log in against this machine. None if
    /// ssh would do more than connect to one of the host's addresses, if that
    /// fails, if anything here is unclear, or once `cancelled`. Then `login`
    /// does it all.
    pub(crate) fn connect_for(
        &self,
        login: &Command,
        host: &str,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Option<(Command, Offer)> {
        let connected = self.offer(login, host, cancelled);
        if connected.is_none() {
            self.known().left_to_ssh = true;
        }
        connected
    }

    /// Whether an ssh has fetched its connection before.
    pub(crate) fn proven(&self) -> bool {
        self.known().proven
    }

    /// After the login that `offer` was for: whether its ssh `failed` without
    /// fetching the connection, so that the login can start again without
    /// one. The connection is closed then.
    pub(crate) fn unused(&self, offer: &Offer, failed: bool) -> bool {
        let unused = failed && offer.take_back();
        let mut known = self.known();
        known.left_to_ssh |= unused;
        known.proven |= !unused;
        unused
    }

    fn known(&self) -> std::sync::MutexGuard<'_, Known> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn offer(
        &self,
        login: &Command,
        host: &str,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Option<(Command, Offer)> {
        let program = program().filter(|_| is_ssh(login.get_program()))?;
        let (route, socket) = self.known().prepare(login, host, &program, cancelled)?;
        let command = with_connection_from(&socket, &program, login)?;
        let listener =
            crate::process::with_inheritance_guard(|| UnixListener::bind(&socket)).ok()?;
        if cancelled() {
            return None;
        }
        let connection = route.connect()?;
        let offered = socket.clone();
        std::thread::Builder::new()
            .spawn(move || {
                if hand_over(&listener, &connection).is_ok() {
                    let _ = std::fs::remove_file(offered);
                }
            })
            .ok()?;
        Some((command, Offer(socket)))
    }
}

/// Where an ssh fetches its connection. The socket is gone once it has.
pub(crate) struct Offer(PathBuf);

impl Offer {
    /// Fetch the connection if nobody has, and close it.
    fn take_back(&self) -> bool {
        match UnixStream::connect(&self.0) {
            Ok(offer) => crate::descriptor_broker::receive_message(&offer, 1)
                .is_ok_and(|(_, connections)| !connections.is_empty()),
            // The offer has expired.
            Err(error) => error.kind() == std::io::ErrorKind::ConnectionRefused,
        }
    }
}

impl Known {
    /// The route for `login`, and a path for the socket to fetch it from.
    fn prepare(
        &mut self,
        login: &Command,
        host: &str,
        program: &str,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Option<(Route, PathBuf)> {
        if self.left_to_ssh {
            return None;
        }
        if self.directory.is_none() {
            self.directory = crate::conn::private_ssh_directory().ok();
        }
        let directory = self.directory.as_ref()?.path();
        self.routes.retain(|(_, found, _)| found.elapsed() < ROUTE);
        let arguments: Vec<OsString> = login.get_args().map(OsString::from).collect();
        let route = match self.routes.iter().find(|(of, _, _)| *of == arguments) {
            Some((_, _, route)) => route.clone(),
            None => {
                let connected = with_connection_from(&directory.join("0"), program, login)?;
                let mut route = Route::direct(&configuration(login, &connected, host, cancelled)?)?;
                route.look_up(cancelled)?;
                self.routes.push((arguments, Instant::now(), route.clone()));
                route
            }
        };
        self.offered += 1;
        Some((route, directory.join(self.offered.to_string())))
    }
}

/// `login`, fetching its connection from `socket`.
fn with_connection_from(socket: &Path, program: &str, login: &Command) -> Option<Command> {
    let socket = socket.to_str().filter(|path| plain(path))?;
    let mut command = Command::new(login.get_program());
    command
        // ssh keeps the first value it is given for an option.
        .args(["-o", "ProxyUseFdpass=yes", "-o"])
        .arg(format!("ProxyCommand={program} {FLAG} {socket}"))
        .args(login.get_args())
        .env("SHELL", SHELL);
    Some(command)
}

/// Give the first process that asks on `listener` the `connection`. Only this
/// user's processes can reach it.
fn hand_over(listener: &UnixListener, connection: &TcpStream) -> std::io::Result<()> {
    let mut asked = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let deadline = Instant::now() + FETCH;
    while asked.revents == 0 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        if unsafe { libc::poll(&mut asked, 1, left.as_millis() as libc::c_int + 1) } < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
    let (asking, _) = crate::process::with_inheritance_guard(|| listener.accept())?;
    crate::descriptor_broker::send_message(asking.as_raw_fd(), &[0], &[connection.as_raw_fd()])
}

/// `syq --ssh-connect SOCKET`: fetch the connection offered there, and send it
/// to ssh over standard output.
pub(crate) fn run(argv: &[OsString]) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let [socket] = argv else {
        anyhow::bail!("{FLAG} is for ssh commands that syq starts");
    };
    let syq = UnixStream::connect(socket).context("fetch the connection for ssh")?;
    let (payload, connections) = crate::descriptor_broker::receive_message(&syq, 1)
        .context("fetch the connection for ssh")?;
    let [connection] = connections.as_slice() else {
        anyhow::bail!("there is no connection for ssh");
    };
    crate::descriptor_broker::send_message(1, &payload, &[connection.as_raw_fd()])
        .context("hand the connection to ssh")
}

/// What ssh says it would do for `login`. None unless it says that it would
/// do the same for `connected`, apart from where the connection comes from.
/// That finds options that exclude each other, and a `Match exec` that
/// depends on the shell.
fn configuration(
    login: &Command,
    connected: &Command,
    host: &str,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Option<String> {
    let deadline = Instant::now() + CONFIGURATION;
    let ask = |command: &Command| {
        crate::ssh_config::SshConfig::for_command(
            command,
            host,
            // A `Match exec` command that takes too long ends as well.
            crate::ssh_config::Group::Own,
            deadline,
            cancelled,
        )
        .ok()
        .map(|config| config.text().to_owned())
    };
    let (login, connected) = std::thread::scope(|scope| {
        let connected = std::thread::Builder::new()
            .spawn_scoped(scope, || ask(connected))
            .ok()?;
        Some((ask(login)?, connected.join().ok()??))
    })?;
    let rest = |config: &str| -> Vec<String> {
        config
            .lines()
            .filter(|line| !line.starts_with("proxy"))
            .map(str::to_owned)
            .collect()
    };
    let value = |name| crate::ssh_config::value(&connected, name);
    let used = value("proxycommand").is_some_and(|command| command.contains(FLAG))
        && matches!(value("proxyusefdpass"), Some("yes" | "true"));
    (used && rest(&login) == rest(&connected)).then_some(login)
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

/// Whether `program` is ssh itself. A script or another program under its
/// name can take connections elsewhere, for instance through a proxy.
fn is_ssh(program: &OsStr) -> bool {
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
    let Some(path) = path.and_then(|path: PathBuf| path.canonicalize().ok()) else {
        return false;
    };
    let mut start = [0; 4];
    path.file_name() == Some(OsStr::new("ssh"))
        && std::fs::File::open(&path)
            .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut start))
            .is_ok()
        // Executables start with bytes that text does not have.
        && start.iter().any(|byte| !matches!(byte, b' '..=b'~' | b'\t' | b'\n' | b'\r'))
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
            && none("canonicalizepermittedcnames")
            && value("bindaddress").is_none()
            && value("bindinterface").is_none()
            && value("connectionattempts")? == "1"
            && !switch("canonicalizehostname")?
            && !switch("checkhostip")?
            && !switch("nohostauthenticationforlocalhost")?
            // Not every build of ssh has this one.
            && switch("gssapitrustdns") != Some(true)
            // ssh would use a connection it finds there and not this one.
            && (none("controlpath") || switch("controlmaster") == Some(true))
            // These depend on the shell, which is `SHELL` for this login.
            && !switch("permitlocalcommand")?
            && !config.contains("${SHELL}");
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
            addresses: Vec::new(),
        })
    }

    /// Find the host's addresses. None if there are none, or if ssh would ask
    /// about its key.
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
                    .is_some()
            };
            if !self.key_files.iter().any(found) {
                return None;
            }
        }
        self.addresses = match self.host.parse() {
            Ok(address) => vec![address],
            // The system may leave out an address family that it has only on
            // its loopback interface, or answer with the other one's address.
            Err(_) => look_up(&self.host, !self.ipv6, deadline, cancelled)
                .filter(|addresses| !addresses.iter().any(IpAddr::is_loopback))?,
        };
        let (ipv4, ipv6) = (self.ipv4, self.ipv6);
        self.addresses
            .retain(|address| if address.is_ipv4() { ipv4 } else { ipv6 });
        (!self.addresses.is_empty()).then_some(())
    }

    fn connect(&self) -> Option<TcpStream> {
        let deadline = Instant::now() + self.timeout;
        self.addresses.iter().find_map(|&address| {
            let left = deadline.saturating_duration_since(Instant::now());
            let address = SocketAddr::new(address, self.port);
            let connection = (!left.is_zero())
                .then(|| TcpStream::connect_timeout(&address, left).ok())
                .flatten()?;
            // As in ssh, the connection is good without these.
            let _ = connection.set_nodelay(true);
            if self.keepalive {
                let _ = socket2::SockRef::from(&connection).set_keepalive(true);
            }
            Some(connection)
        })
    }
}

/// What `command` prints, if it succeeds.
fn answer(
    command: &mut Command,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> Option<String> {
    let output = crate::process::capture_output_bounded_in_this_group(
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
canonicalizepermittedcnames none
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
            "canonicalizepermittedcnames *.a.example:*.b.example",
            "checkhostip yes",
            "controlpath /home/alice/.ssh/shared",
            "gssapitrustdns yes",
            "identityfile ~/.ssh/${SHELL}",
            "nohostauthenticationforlocalhost yes",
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
    fn only_ssh_itself_is_given_a_connection() {
        let directory = crate::test_support::tempdir().unwrap();
        let path = directory.path().join("ssh");
        std::fs::write(&path, b"\x7fELF\x02\x01").unwrap();
        assert!(is_ssh(path.as_os_str()));
        // Under another name it may be anything.
        let other = directory.path().join("firejail");
        std::fs::rename(&path, &other).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(!is_ssh(path.as_os_str()));
        std::fs::remove_file(&path).unwrap();
        assert!(!is_ssh(path.as_os_str()));
        std::fs::write(&path, b"#!/bin/sh\nexec proxychains ssh \"$@\"\n").unwrap();
        assert!(!is_ssh(path.as_os_str()));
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
            route.key_name = None;
            route.host = host.into();
            route.look_up(&|| false).map(|()| route.addresses)
        };
        assert_eq!(find("addressfamily any", "no-such-host.invalid"), None);
        assert_eq!(find("addressfamily any", "localhost"), None);
        assert_eq!(
            find("addressfamily any", "127.0.0.1"),
            Some(vec!["127.0.0.1".parse().unwrap()])
        );
        assert_eq!(find("addressfamily inet6", "127.0.0.1"), None);
    }

    #[test]
    fn the_next_address_is_tried_after_a_refusal() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut route = Route::direct(DIRECT).unwrap();
        route.port = listener.local_addr().unwrap().port();
        route.addresses = vec!["::1".parse().unwrap(), "127.0.0.1".parse().unwrap()];
        let connection = route.connect().unwrap();
        assert_eq!(
            connection.peer_addr().unwrap(),
            listener.local_addr().unwrap()
        );
        assert!(connection.nodelay().unwrap());
        assert!(socket2::SockRef::from(&connection).keepalive().unwrap());
        drop(listener);
        assert!(route.connect().is_none());
    }
}
