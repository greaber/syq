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

use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::AsRawFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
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

/// How long the address lookup may take. ssh need not repeat one that worked.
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

/// The connections for the logins that share a `SshMultiplexer`.
#[derive(Debug, Default)]
pub(crate) struct Connections(Mutex<Known>);

#[derive(Debug, Default)]
struct Known {
    /// ssh had to connect for one login, so it does for the ones after it.
    left_to_ssh: bool,
    /// The route for the arguments of each login so far. A `Match` in ssh's
    /// configuration can depend on the remote command.
    routes: Vec<(Vec<OsString>, Route)>,
    /// Holds a socket for each connection until ssh has fetched it.
    directory: Option<crate::private_broker::SignalCleanedDir>,
    offered: u64,
}

impl Connections {
    /// Connect for `login`, a complete ssh command for `host`, and return the
    /// command that uses the connection. It must start at once: a server
    /// counts a connection that does not log in against this machine. None if
    /// ssh would do more than connect to one of the host's addresses, if that
    /// fails, or if anything here is unclear. Then `login` does it all.
    pub(crate) fn connect_for(&self, login: &Command, host: &str) -> Option<Command> {
        let Some(command) = self.offer(login, host) else {
            self.known().left_to_ssh = true;
            return None;
        };
        let mut connected = Command::new(login.get_program());
        connected
            // ssh keeps the first value it is given for an option.
            .args(["-o", "ProxyUseFdpass=yes", "-o"])
            .arg(format!("ProxyCommand={command}"))
            .args(login.get_args())
            .env("SHELL", SHELL);
        Some(connected)
    }

    fn known(&self) -> std::sync::MutexGuard<'_, Known> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Connect, and return the command that fetches the connection.
    fn offer(&self, login: &Command, host: &str) -> Option<String> {
        let program = program()?;
        let (route, socket) = self.known().prepare(login, host)?;
        let command = format!(
            "{program} {FLAG} {}",
            socket.to_str().filter(|path| plain(path))?
        );
        let listener = UnixListener::bind(&socket).ok()?;
        let connection = route.connect()?;
        std::thread::Builder::new()
            .spawn(move || {
                let _ = hand_over(&listener, &connection);
                let _ = std::fs::remove_file(&socket);
            })
            .ok()?;
        Some(command)
    }
}

impl Known {
    /// The route for `login`, and a path for the socket to fetch it from.
    fn prepare(&mut self, login: &Command, host: &str) -> Option<(Route, std::path::PathBuf)> {
        if self.left_to_ssh {
            return None;
        }
        let arguments: Vec<OsString> = login.get_args().map(OsString::from).collect();
        let route = match self.routes.iter().find(|(of, _)| *of == arguments) {
            Some((_, route)) => route.clone(),
            None => {
                let mut route = Route::direct(&configuration(login, host)?)?;
                route.look_up()?;
                self.routes.push((arguments, route.clone()));
                route
            }
        };
        if self.directory.is_none() {
            self.directory =
                crate::private_broker::SignalCleanedDir::when_signals_are_handled("syq-ssh-").ok();
        }
        self.offered += 1;
        let socket = self
            .directory
            .as_ref()?
            .path()
            .join(self.offered.to_string());
        Some((route, socket))
    }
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
        // An interrupted wait goes on.
        unsafe { libc::poll(&mut asked, 1, left.as_millis() as libc::c_int + 1) };
    }
    let (asking, _) = listener.accept()?;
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
    syq.set_read_timeout(Some(FETCH))?;
    let (payload, connections) = crate::descriptor_broker::receive_message(&syq, 1)
        .context("fetch the connection for ssh")?;
    let [connection] = connections.as_slice() else {
        anyhow::bail!("there is no connection for ssh");
    };
    crate::descriptor_broker::send_message(1, &payload, &[connection.as_raw_fd()])
        .context("hand the connection to ssh")
}

/// What ssh says it would do for `login`. ssh also evaluates `Match exec`
/// with the shell, so None if the user's and `SHELL` disagree.
fn configuration(login: &Command, host: &str) -> Option<String> {
    let deadline = Instant::now() + CONFIGURATION;
    let ask = |shell: Option<&str>| {
        crate::ssh_config::SshConfig::for_command(
            login,
            host,
            shell,
            // A `Match exec` command that takes too long ends as well.
            crate::ssh_config::Group::Own,
            deadline,
            &|| false,
        )
        .ok()
        .map(|config| config.text().to_owned())
    };
    let users = std::env::var_os("SHELL");
    if users.is_none_or(|shell| shell.is_empty() || shell == SHELL) {
        return ask(None);
    }
    std::thread::scope(|scope| {
        let ours = std::thread::Builder::new()
            .spawn_scoped(scope, || ask(Some(SHELL)))
            .ok()?;
        let users = ask(None);
        users.filter(|users| ours.join().ok().flatten().as_ref() == Some(users))
    })
}

/// A path that starts this build while this process runs.
fn program() -> Option<String> {
    // The file syq started from can be replaced meanwhile (`self_command`).
    // Another process can follow this link only while this one is dumpable,
    // which a program its user cannot read is not.
    #[cfg(target_os = "linux")]
    let program = (unsafe { libc::prctl(libc::PR_GET_DUMPABLE) } == 1)
        .then(|| format!("/proc/{}/exe", std::process::id()))?;
    #[cfg(not(target_os = "linux"))]
    let program = {
        let command = crate::process::self_command().ok()?;
        command.get_program().to_str()?.to_owned()
    };
    plain(&program).then_some(program)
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
        let unset = |name| value(name).is_none_or(|value| value == "none");
        // ssh prints some of its switches as true or false.
        let switch = |name| match value(name)? {
            "yes" | "true" => Some(true),
            "no" | "false" => Some(false),
            _ => None,
        };
        let direct = ["proxycommand", "proxyjump", "bindaddress", "bindinterface"]
            .into_iter()
            .all(unset)
            // ssh does these only for a connection it makes itself.
            && !switch("canonicalizehostname")?
            && !switch("checkhostip")?
            && !switch("nohostauthenticationforlocalhost")?
            // It would run in `SHELL`.
            && !switch("permitlocalcommand")?
            && value("connectionattempts")? == "1";
        let (ipv4, ipv6) = match value("addressfamily")? {
            "any" => (true, true),
            "inet" => (true, false),
            "inet6" => (false, true),
            _ => return None,
        };
        let host = value("hostname")?;
        (direct && plain(host)).then_some(Self {
            host: host.to_owned(),
            port: value("port")?.parse().ok()?,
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

    /// Find the host's addresses. None if there are none.
    fn look_up(&mut self) -> Option<()> {
        self.addresses = match self.host.parse() {
            Ok(address) => vec![address],
            // The system may leave out an address family that it has only on
            // its loopback interface, or answer with the other one's address.
            Err(_) => look_up(&self.host, !self.ipv6, Instant::now() + LOOKUP)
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

/// Ask the system's own resolver. A statically linked syq knows only DNS and
/// /etc/hosts, while ssh also finds names through the system's NSS modules,
/// such as `.local` ones.
#[cfg(target_os = "linux")]
fn look_up(host: &str, only_ipv4: bool, deadline: Instant) -> Option<Vec<IpAddr>> {
    let output = crate::process::capture_output_bounded_in_this_group(
        &format!("the address lookup for {host}"),
        Command::new("getent")
            // Broken IPv6 name service can be why there is only IPv4.
            .args([if only_ipv4 { "ahostsv4" } else { "ahosts" }, host])
            .stdin(std::process::Stdio::null()),
        deadline,
        &|| false,
        64 * 1024,
    )
    .ok()?;
    output.status.success().then_some(())?;
    parse_getent(std::str::from_utf8(&output.stdout).ok()?)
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
fn look_up(host: &str, _only_ipv4: bool, deadline: Instant) -> Option<Vec<IpAddr>> {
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

    const DIRECT: &str = "host box\nuser alice\nhostname box.example\nport 2200\naddressfamily any\ncanonicalizehostname false\ncheckhostip no\nnohostauthenticationforlocalhost no\npermitlocalcommand no\ntcpkeepalive true\nconnectionattempts 1\nconnecttimeout none\n";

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
                ipv4: true,
                ipv6: true,
                timeout: CONNECT,
                keepalive: true,
                addresses: Vec::new(),
            }
        );
        // Older and newer ssh print switches differently.
        assert_eq!(Route::direct(&with("tcpkeepalive yes")), Some(route));
        assert!(!Route::direct(&with("tcpkeepalive no")).unwrap().keepalive);
        for (timeout, expected) in [
            ("1", Duration::from_secs(1)),
            ("90", CONNECT),
            ("0", CONNECT),
        ] {
            let route = Route::direct(&with(&format!("connecttimeout {timeout}"))).unwrap();
            assert_eq!(route.timeout, expected);
        }
        assert!(!Route::direct(&with("addressfamily inet")).unwrap().ipv6);
        assert!(!Route::direct(&with("addressfamily inet6")).unwrap().ipv4);
        assert!(Route::direct(&with("proxyjump none")).is_some());
    }

    #[test]
    fn what_only_ssh_does_is_left_to_ssh() {
        for line in [
            "proxycommand nc %h %p",
            "proxyjump bastion",
            "bindaddress 10.0.0.2",
            "bindinterface wg0",
            "canonicalizehostname yes",
            "canonicalizehostname always",
            "checkhostip yes",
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
            route.look_up().map(|()| route.addresses)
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
