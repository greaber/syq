//! Opens the TCP connection for an SSH login, with Nagle's algorithm off.
//!
//! OpenSSH turns it off only once a session starts. Until then its small
//! packets wait for the server to acknowledge the ones before, which costs a
//! login more than two round trips. On a local network it waits twice for a
//! delayed acknowledgement instead, 40 ms each. No option of ssh changes
//! that, but `ProxyUseFdpass` lets a `ProxyCommand` hand ssh a socket it has
//! connected and prepared. The command then ends: no data goes through it.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::AsRawFd as _;
use std::process::Command;
use std::time::{Duration, Instant};

pub(crate) const FLAG: &str = "--ssh-connect";

/// How long reading ssh's configuration and looking up the host may take
/// together. After that ssh connects by itself.
const PREPARATION: Duration = Duration::from_secs(2);

/// The ssh options that make this syq connect for `login`, a complete ssh
/// command up to its destination `host`. None if ssh would do more than
/// connect to one of the host's addresses, or if anything here is unclear:
/// then ssh connects by itself and reports any problem.
pub(crate) fn options(login: &Command, host: &str) -> Option<[String; 4]> {
    let deadline = Instant::now() + PREPARATION;
    let program = program()?;
    let shell = std::env::var("SHELL").ok();
    if !shell.as_deref().is_none_or(runs_commands) {
        return None;
    }
    let config = crate::ssh_config::SshConfig::for_command(
        login,
        host,
        crate::ssh_config::Group::Callers,
        deadline,
        &|| false,
    )
    .ok()?;
    let route = Route::direct(config.text())?;
    let addresses = route.addresses(deadline)?;
    Some([
        "-o".into(),
        format!("ProxyCommand={}", route.command(&program, &addresses)),
        "-o".into(),
        "ProxyUseFdpass=yes".into(),
    ])
}

/// ssh starts a `ProxyCommand` with the user's shell. Some accounts have one
/// that runs nothing, which does not matter to a connection ssh makes itself.
fn runs_commands(shell: &str) -> bool {
    let name = shell.rsplit('/').next().unwrap_or(shell);
    ["sh", "bash", "dash", "ksh", "mksh", "zsh", "fish"].contains(&name)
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
    let program = std::env::current_exe()
        .ok()?
        .into_os_string()
        .into_string()
        .ok()?;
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
#[derive(Debug, PartialEq, Eq)]
struct Route {
    host: String,
    port: u16,
    ipv4: bool,
    ipv6: bool,
    /// In seconds, or 0 for the system's own limit.
    timeout: u32,
    keepalive: bool,
}

impl Route {
    /// The route in `config`, as `ssh -G` prints it.
    fn direct(config: &str) -> Option<Self> {
        let value = |name| crate::ssh_config::value(config, name).map(str::trim);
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
                "none" => 0,
                seconds => seconds.parse().ok()?,
            },
            keepalive: switch("tcpkeepalive")?,
        })
    }

    /// The host's addresses, in the order ssh would try them. None if there
    /// are none, so that ssh looks for itself and says so.
    fn addresses(&self, deadline: Instant) -> Option<Vec<IpAddr>> {
        let addresses: Vec<IpAddr> = match self.host.parse() {
            Ok(address) => vec![address],
            Err(_) => look_up(&self.host, deadline)?,
        }
        .into_iter()
        .filter(|address| {
            if address.is_ipv4() {
                self.ipv4
            } else {
                self.ipv6
            }
        })
        .collect();
        (!addresses.is_empty()).then_some(addresses)
    }

    fn command(&self, program: &str, addresses: &[IpAddr]) -> String {
        let keepalive = if self.keepalive { "yes" } else { "no" };
        let mut command = format!(
            "{program} {FLAG} {} {keepalive} {} {}",
            self.timeout, self.host, self.port
        );
        for address in addresses {
            command.push_str(&format!(" {address}"));
        }
        command
    }
}

/// Ask the system's own resolver. A statically linked syq knows only DNS and
/// /etc/hosts, while ssh also finds names through the system's NSS modules,
/// such as `.local` ones.
#[cfg(target_os = "linux")]
fn look_up(host: &str, deadline: Instant) -> Option<Vec<IpAddr>> {
    let output = crate::process::capture_output_bounded_in_this_group(
        &format!("the address lookup for {host}"),
        Command::new("getent")
            .args(["ahosts", host])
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
fn look_up(host: &str, deadline: Instant) -> Option<Vec<IpAddr>> {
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

/// `syq --ssh-connect TIMEOUT KEEPALIVE HOST PORT ADDRESS...`: connect, and
/// send the socket to ssh over standard output. A failure is reported in
/// ssh's words, which syq and people recognize.
pub(crate) fn run(argv: &[std::ffi::OsString]) -> Result<(), String> {
    let usage = || format!("syq: {FLAG} is for ssh commands that syq starts");
    let argv: Option<Vec<&str>> = argv.iter().map(|argument| argument.to_str()).collect();
    let Some([timeout, keepalive, host, port, addresses @ ..]) = argv.as_deref() else {
        return Err(usage());
    };
    let timeout = timeout.parse().map_err(|_| usage())?;
    let port = port.parse().map_err(|_| usage())?;
    end_with_ssh().map_err(|error| format!("syq: watch for the end of ssh: {error}"))?;
    let mut failure = None;
    for address in addresses.iter() {
        let address = SocketAddr::new(address.parse().map_err(|_| usage())?, port);
        match connect(address, timeout, *keepalive == "yes") {
            Ok(stream) => {
                return crate::descriptor_broker::send_message(1, &[0], &[stream.as_raw_fd()])
                    .map_err(|error| format!("syq: hand the connection to ssh: {error}"));
            }
            Err(error) => failure = Some(error),
        }
    }
    let failure = failure.ok_or_else(usage)?;
    let reason = match failure.kind() {
        io::ErrorKind::TimedOut => "Connection timed out".to_owned(),
        _ => {
            let reason = failure.to_string();
            reason
                .split(" (os error")
                .next()
                .unwrap_or(&reason)
                .to_owned()
        }
    };
    Err(format!("ssh: connect to host {host} port {port}: {reason}"))
}

fn connect(address: SocketAddr, timeout: u64, keepalive: bool) -> io::Result<TcpStream> {
    let stream = match timeout {
        0 => TcpStream::connect(address)?,
        seconds => TcpStream::connect_timeout(&address, Duration::from_secs(seconds))?,
    };
    stream.set_nodelay(true)?;
    if keepalive {
        socket2::SockRef::from(&stream).set_keepalive(true)?;
    }
    Ok(stream)
}

/// End this process when ssh ends, which is when the other end of standard
/// output closes. A connection attempt can last minutes otherwise.
fn end_with_ssh() -> io::Result<()> {
    std::thread::Builder::new()
        .spawn(|| {
            let mut ssh = libc::pollfd {
                fd: 1,
                events: libc::POLLIN,
                revents: 0,
            };
            while unsafe { libc::poll(&mut ssh, 1, -1) } < 0
                && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
            {}
            unsafe { libc::_exit(255) }
        })
        .map(drop)
}

/// How the lines begin that ssh itself prints when it gets no socket, after
/// `run` has said why.
const AFTERMATH: [&[u8]; 2] = [
    b"mm_receive_fd: ",
    b"proxy dialer did not pass back a connection",
];

/// Removes the `AFTERMATH` lines from ssh's error output as it arrives.
#[derive(Default)]
pub(crate) struct WithoutAftermath {
    line: Line,
}

enum Line {
    /// So far it could still become one of the lines.
    Start(Vec<u8>),
    Shown,
    Dropped,
}

impl Default for Line {
    fn default() -> Self {
        Self::Start(Vec::new())
    }
}

impl WithoutAftermath {
    /// What to show of `input`, holding back no more than the start of a line.
    pub(crate) fn pass(&mut self, input: &[u8]) -> Vec<u8> {
        let mut shown = Vec::with_capacity(input.len());
        for &byte in input {
            match &mut self.line {
                Line::Start(start) => {
                    start.push(byte);
                    if AFTERMATH.contains(&start.as_slice()) {
                        self.line = Line::Dropped;
                    } else if !AFTERMATH.iter().any(|line| line.starts_with(start)) {
                        shown.append(start);
                        self.line = Line::Shown;
                    }
                }
                Line::Shown => shown.push(byte),
                Line::Dropped => {}
            }
            if byte == b'\n' {
                self.line = Line::default();
            }
        }
        shown
    }

    /// What was still held back when the output ended.
    pub(crate) fn finish(self) -> Vec<u8> {
        match self.line {
            Line::Start(start) => start,
            Line::Shown | Line::Dropped => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{FromRawFd as _, OwnedFd};

    const DIRECT: &str = "host box\nuser alice\nhostname box.example\nport 2200\naddressfamily any\ncanonicalizehostname false\ncheckhostip no\nnohostauthenticationforlocalhost no\ntcpkeepalive true\nconnectionattempts 1\nconnecttimeout none\n";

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
                timeout: 0,
                keepalive: true,
            }
        );
        assert_eq!(
            route.command(
                "/proc/7/exe",
                &["::1".parse().unwrap(), "10.0.0.1".parse().unwrap()]
            ),
            "/proc/7/exe --ssh-connect 0 yes box.example 2200 ::1 10.0.0.1"
        );
        // Older and newer ssh print switches differently.
        assert_eq!(Route::direct(&with("tcpkeepalive yes")), Some(route));
        assert!(!Route::direct(&with("tcpkeepalive no")).unwrap().keepalive);
        assert_eq!(Route::direct(&with("connecttimeout 9")).unwrap().timeout, 9);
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
            "connectionattempts 3",
            "connecttimeout soon",
            "addressfamily unix",
            "hostname $(reboot)",
            "hostname fe80::1%eth0",
            "hostname -v",
            "hostname ",
            "tcpkeepalive perhaps",
        ] {
            assert_eq!(Route::direct(&with(line)), None, "{line}");
        }
        assert_eq!(Route::direct(""), None);
    }

    #[test]
    fn only_a_shell_that_runs_commands_can_start_the_helper() {
        assert!(runs_commands("/bin/bash"));
        assert!(runs_commands("zsh"));
        assert!(!runs_commands("/usr/sbin/nologin"));
        assert!(!runs_commands("/bin/false"));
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
    fn an_unknown_name_is_left_to_ssh() {
        let route = Route::direct(&with("hostname no-such-host.invalid")).unwrap();
        assert_eq!(route.addresses(Instant::now() + PREPARATION), None);
        let local = Route::direct(&with("hostname localhost")).unwrap();
        assert!(local
            .addresses(Instant::now() + Duration::from_secs(20))
            .unwrap()
            .iter()
            .all(IpAddr::is_loopback));
        let family = Route::direct(&with("addressfamily inet6")).unwrap();
        let family = Route {
            host: "127.0.0.1".into(),
            ..family
        };
        assert_eq!(family.addresses(Instant::now() + PREPARATION), None);
    }

    #[test]
    fn a_connection_has_nagle_off() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = connect(listener.local_addr().unwrap(), 5, true).unwrap();
        assert!(stream.nodelay().unwrap());
        assert!(socket2::SockRef::from(&stream).keepalive().unwrap());
        // The descriptor ssh receives is the same socket.
        let copy = unsafe { OwnedFd::from_raw_fd(libc::dup(stream.as_raw_fd())) };
        assert!(TcpStream::from(copy).nodelay().unwrap());
    }

    #[test]
    fn only_what_ssh_adds_to_a_reported_failure_is_removed() {
        let output = b"mm_receive\nWarning: mm_receive_fd: x\r\nssh: connect to host h port 22: Connection refused\nmm_receive_fd: recvmsg: expected received 1 got 0\r\nproxy dialer did not pass back a connection\r\nprox";
        let expected = b"mm_receive\nWarning: mm_receive_fd: x\r\nssh: connect to host h port 22: Connection refused\nprox";
        for size in [1, 7, output.len()] {
            let mut filter = WithoutAftermath::default();
            let mut shown = Vec::new();
            for chunk in output.chunks(size) {
                shown.extend(filter.pass(chunk));
            }
            shown.extend(filter.finish());
            assert_eq!(shown.as_slice(), expected.as_slice(), "chunks of {size}");
        }
        // A prompt without a line end is not held back.
        assert_eq!(
            WithoutAftermath::default().pass(b"Password: "),
            b"Password: "
        );
    }
}
