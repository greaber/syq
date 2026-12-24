//! SSH logins whose TCP connection syq opens (`src/ssh_connect.rs`).
use super::*;
use std::net::TcpListener;

/// Stands in for OpenSSH: prints `config` for `-G`, takes a connection from
/// a `ProxyCommand` as OpenSSH does, and runs the remote command here.
fn fake_ssh(t: &Tmp, port: u16, config: &str) -> PathBuf {
    let ssh = t.path("bin/ssh");
    executable(
        &ssh,
        format!(
            r#"#!/usr/bin/env python3
import os, signal, socket, subprocess, sys, threading
arguments = sys.argv[1:]
prefix = 'ProxyCommand='
commands = [argument[len(prefix):] for argument in arguments if argument.startswith(prefix)]
if arguments[0] == '-G':
    if os.environ.get('FAKE_NO_FETCH') == 'interrupts the question':
        os.kill(os.getppid(), signal.SIGINT)
        signal.pause()
    if 'match exec' in '''{config}''' and not os.access(os.environ['SHELL'], os.X_OK):
        sys.exit(255)
    if commands:
        print('proxycommand', commands[0])
        print('proxyusefdpass yes')
    if '-S' in arguments:
        print('controlpath', arguments[arguments.index('-S') + 1])
        master = 'ControlMaster=yes' in arguments or '-M' in arguments
        print('controlmaster', 'true' if master else 'auto')
    print('''{config}
hostname 127.0.0.1
port {port}
addressfamily any
canonicalizehostname false
checkhostip no
nohostauthenticationforlocalhost no
permitlocalcommand no
stricthostkeychecking accept-new
tcpkeepalive true
serveraliveinterval 0
serveralivecountmax 3
connectionattempts 1
connecttimeout none''')
    sys.exit()
if arguments[0] == '-V' or '-O' in arguments:
    sys.exit()
log = open(os.environ['FAKE_RSH_LOG'], 'a')
# How anybody would find out that the server is gone.
asks = open(os.environ['FAKE_RSH_LOG'] + '.asks', 'a')
receives = ['to receive'] if '-R' in arguments else []
if commands:
    assert arguments[:3] == ['-o', 'ProxyUseFdpass=yes', '-o'], arguments
    if 'FAKE_NO_FETCH' in os.environ:
        print('ssh gets no connection', file=log, flush=True)
        if os.environ['FAKE_NO_FETCH'] == 'interrupted':
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            os.kill(os.getpid(), signal.SIGINT)
        if os.environ['FAKE_NO_FETCH'] == 'interrupts syq':
            os.kill(os.getppid(), signal.SIGINT)
            signal.pause()
        sys.exit(255)
    ours, theirs = socket.socketpair()
    helper = subprocess.Popen([os.environ['SHELL'], '-c', 'exec ' + commands[0]], stdin=theirs, stdout=theirs)
    theirs.close()
    received = threading.Event()
    def close_other_sockets():
        while not received.is_set():
            for end in socket.socketpair():
                end.close()
    if 'FAKE_OTHERS_CLOSE_SOCKETS' in os.environ:
        threading.Thread(target=close_other_sockets, daemon=True).start()
    data, descriptors, _, _ = socket.recv_fds(ours, 1, 1)
    received.set()
    ours.close()
    if not descriptors:
        sys.exit('proxy dialer did not pass back a connection')
    assert helper.wait() == 0
    connection = socket.socket(fileno=descriptors[0])
    try:
        # The server says nothing here.
        assert connection.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT), 'shut down'
    except BlockingIOError:
        pass
    nodelay = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) != 0
    # On macOS, the option has another name, which older Pythons do not know.
    option = getattr(socket, 'TCP_KEEPIDLE', getattr(socket, 'TCP_KEEPALIVE', 0x10))
    after = connection.getsockopt(socket.IPPROTO_TCP, option)
    if connection.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE):
        print('the system asks after', after, file=asks, flush=True)
    print('syq connected to', connection.getpeername()[1], 'nodelay', nodelay, *receives, file=log, flush=True)
else:
    print('ssh connects', file=log, flush=True)
    options = [argument for argument in arguments if argument.startswith('ServerAlive')]
    print('ssh asks', *options, file=asks, flush=True)
if 'ControlPath=none' in arguments and 'FAKE_OWN_LOGIN' in os.environ:
    open(os.environ['FAKE_OWN_LOGIN'], 'w')
if '-R' in arguments:
    os.write(1, b'\0\0\0\7"Ready"')
    signal.pause()
os.execv('/bin/sh', ['/bin/sh', '-c', arguments[-1]])
"#
        )
        .as_bytes(),
    );
    ssh
}

/// Copies a file with a user's shell that prints something as it starts, and
/// returns the lines that the fake ssh logged.
fn copy(t: &Tmp, ssh: &Path, set: &[(&str, &str)]) -> Vec<String> {
    let output = run(t, ssh, set);
    assert_output_ok(&output);
    let stderr = stderr_of(&output);
    assert!(!stderr.contains("proxy dialer"), "{stderr}");
    assert_eq!(fs::read(t.path("copy")).unwrap(), b"payload");
    logged(t)
}

fn logged(t: &Tmp) -> Vec<String> {
    lines_of(&t.path("rsh.log"))
}

fn lines_of(log: &Path) -> Vec<String> {
    if !log.exists() {
        return Vec::new();
    }
    let log = fs::read_to_string(log).unwrap();
    log.lines().map(str::to_owned).collect()
}

fn run(t: &Tmp, ssh: &Path, set: &[(&str, &str)]) -> Output {
    write(&t.path("source"), b"payload");
    syq(t)
        .args(["cp", "source", "--to", "server", "--as"])
        .arg(t.path("copy"))
        .args(["--no-tcp", "--syq-path", env!("CARGO_BIN_EXE_syq"), "--rsh"])
        .arg(ssh)
        .envs(set.iter().copied())
        .capture_output()
        .unwrap()
}

fn syq(t: &Tmp) -> Command {
    let shell = t.path("bin/shell");
    executable(&shell, b"#!/bin/sh\necho welcome\nexec /bin/sh \"$@\"\n");
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .env("PATH", format!("{}:/usr/bin:/bin", t.s("bin")))
        .env("HOME", t.path(""))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_RUNTIME_DIR", t.runtime())
        .env("SHELL", shell)
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .env("SYQ_TEST_SSH_SCRIPT", "1")
        .current_dir(t.path(""));
    command
}

fn listen() -> (TcpListener, u16) {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    (server, port)
}

#[test]
fn a_login_uses_the_connection_syq_opened_with_nagle_off() {
    let t = Tmp::new();
    let (_server, port) = listen();
    let log = copy(&t, &fake_ssh(&t, port, ""), &[]);
    assert_eq!(log[0], format!("syq connected to {port} nodelay True"));
}

/// macOS may shut down a connection on its way to ssh when a program closes a
/// Unix socket, unless a process has it open.
#[test]
fn a_connection_reaches_ssh_while_other_programs_close_sockets() {
    let t = Tmp::new();
    let (_server, port) = listen();
    let ssh = fake_ssh(&t, port, "");
    for _ in 0..5 {
        let log = copy(&t, &ssh, &[("FAKE_OTHERS_CLOSE_SOCKETS", "1")]);
        let connected = format!("syq connected to {port} nodelay True");
        assert_eq!(log[0], connected);
        assert!(log.iter().all(|line| *line == connected), "{log:?}");
        fs::remove_file(t.path("copy")).unwrap();
        fs::remove_file(t.path("rsh.log")).unwrap();
    }
}

#[test]
fn a_configured_proxy_is_left_to_ssh() {
    let t = Tmp::new();
    let (_server, port) = listen();
    let log = copy(&t, &fake_ssh(&t, port, "proxyjump bastion"), &[]);
    assert!(log.iter().all(|line| line == "ssh connects"), "{log:?}");
}

/// ssh asks the user about a host it does not know, and names the address
/// there only of a connection it made itself.
#[test]
fn a_host_whose_key_ssh_would_ask_about_is_left_to_ssh() {
    let t = Tmp::new();
    let (_server, port) = listen();
    let known = t.path("known_hosts");
    let config = format!(
        "stricthostkeychecking ask\nuserknownhostsfile {} {}",
        t.s("no-such-file"),
        known.display()
    );
    let ssh = fake_ssh(&t, port, &config);
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    // A server can show its own key even where a certificate is expected.
    let unknown =
        format!("127.0.0.1 {key}\n@cert-authority [127.0.0.1]:{port} {key}\n  @revoked * {key}\n");
    write(&known, unknown.as_bytes());
    let log = copy(&t, &ssh, &[]);
    assert!(log.iter().all(|line| line == "ssh connects"), "{log:?}");
    fs::remove_file(t.path("rsh.log")).unwrap();
    write(
        &known,
        format!("{unknown}[127.0.0.1]:{port} {key}\n").as_bytes(),
    );
    let log = copy(&t, &ssh, &[]);
    assert_eq!(log[0], format!("syq connected to {port} nodelay True"));
}

/// ssh then tries for itself, and says what is wrong.
#[test]
fn a_host_that_refuses_is_left_to_ssh() {
    let t = Tmp::new();
    let (server, port) = listen();
    drop(server);
    let log = copy(&t, &fake_ssh(&t, port, ""), &[]);
    assert!(log.iter().all(|line| line == "ssh connects"), "{log:?}");
}

/// The server sees no connection for an ssh that cannot use it.
#[test]
fn a_login_whose_ssh_does_not_ask_starts_again_without_a_connection() {
    let t = Tmp::new();
    let (server, port) = listen();
    let log = copy(&t, &fake_ssh(&t, port, ""), &[("FAKE_NO_FETCH", "1")]);
    assert_eq!(log[0], "ssh gets no connection");
    assert!(log.len() > 1, "{log:?}");
    assert!(
        log[1..].iter().all(|line| line == "ssh connects"),
        "{log:?}"
    );
    server.set_nonblocking(true).unwrap();
    assert!(server.accept().is_err());
}

/// A connection can die without notice. By itself, ssh would find out only after
/// hours, or never if that happens beyond a host on the way. A session asks as
/// well, since ssh makes a connection of its own if the server refuses it.
#[test]
fn every_login_of_a_copy_asks_for_signs_of_life() {
    let system = "the system asks after 30";
    let ssh_asks = "ssh asks ServerAliveInterval=30 ServerAliveCountMax=30";
    let nobody = "ssh asks";
    let unknown = "stricthostkeychecking ask\nuserknownhostsfile no-such-file";
    let jump = |setting: &str| format!("proxyjump bastion\n{setting}");
    let own = " -oServerAliveInterval=0";
    let on_the_way = " '-oProxyCommand=ssh -oServerAliveInterval=15 bastion'";
    // What ssh is told, an option of the user's, whether ssh gets no connection
    // from syq, and who asks for the first login and for the others.
    for (config, option, fails, first, others) in [
        (String::new(), "", false, system, ssh_asks),
        (String::new(), "", true, ssh_asks, ssh_asks),
        (unknown.into(), "", false, ssh_asks, ssh_asks),
        (jump(""), "", false, ssh_asks, ssh_asks),
        (jump(""), on_the_way, false, ssh_asks, ssh_asks),
        // ssh does not say much about this at first.
        (jump("match exec"), "", false, ssh_asks, ssh_asks),
        // The user's choice stays.
        (jump("serveraliveinterval 60"), "", false, nobody, nobody),
        (jump("serveralivecountmax 5"), "", false, nobody, nobody),
        (jump("tcpkeepalive no"), "", false, nobody, nobody),
        (jump(""), own, false, nobody, nobody),
    ] {
        let t = Tmp::new();
        let (_server, port) = listen();
        let ssh = fake_ssh(&t, port, &config);
        for file in ["one", "two"] {
            write(&t.path("from").join(file), &prng(5 << 20, 1));
        }
        let mut copy = syq(&t);
        copy.args(["cp", "--performance-tuning", "workers=2", "--no-tcp"])
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq"), "--rsh"])
            .arg(format!("{}{option}", ssh.display()))
            .args(["--srcs-in", "from", "--to", "server", "--into"])
            .arg(t.path("copy"))
            // The first worker has a session. The other one has a login of its
            // own, for which the first one waits here.
            .env("SYQ_TEST_HOLD_REQUEST", "write")
            .env("SYQ_TEST_HOLD_REQUEST_READY_FILE", t.path("held"))
            .env("SYQ_TEST_HOLD_REQUEST_CONTINUE_FILE", t.path("own-login"))
            .env("FAKE_OWN_LOGIN", t.path("own-login"));
        if fails {
            copy.env("FAKE_NO_FETCH", "1");
        }
        assert_output_ok(&copy.capture_output().unwrap());
        assert!(t.path("held").exists());
        let asks = lines_of(&t.path("rsh.log.asks"));
        assert!(asks.len() > 2, "{config:?}{option}: {asks:?}");
        // Another login can get a connection from syq as well.
        let expected = |asks: &String| asks == first || asks == others;
        assert!(
            asks[0] == first && asks.iter().all(expected),
            "{config:?}{option}: {asks:?}"
        );
    }
}

/// The first login lasts as long as the copy, which the source coordinates.
#[test]
fn every_login_of_a_copy_between_servers_asks_for_signs_of_life() {
    for authentication in ["own-credentials", "full-agent"] {
        for (config, fails) in [("", true), ("proxyjump bastion", false)] {
            let t = Tmp::new();
            let (_server, port) = listen();
            fake_ssh(&t, port, config);
            write(&t.path("source"), b"payload");
            let mut copy = syq(&t);
            copy.args(["cp", "--peer-auth", authentication, "--no-tcp"])
                .args(["--syq-path", env!("CARGO_BIN_EXE_syq"), "--from", "one"])
                .arg(t.path("source"))
                .args(["--to", "two", "--as"])
                .arg(t.path("copy"));
            if fails {
                copy.env("FAKE_NO_FETCH", "1");
            }
            assert_output_ok(&copy.capture_output().unwrap());
            let asks = lines_of(&t.path("rsh.log.asks"));
            let options = "ssh asks ServerAliveInterval=30 ServerAliveCountMax=30";
            let all = asks.len() > 1 && asks.iter().all(|asks| asks == options);
            assert!(all, "{authentication} {config:?}: {asks:?}");
        }
    }
}

/// Whatever interrupted ssh is about to end syq as well.
#[test]
fn an_interrupted_login_does_not_start_again() {
    let t = Tmp::new();
    let (_server, port) = listen();
    let ssh = fake_ssh(&t, port, "");
    let output = run(&t, &ssh, &[("FAKE_NO_FETCH", "interrupted")]);
    assert!(!output.status.success());
    let stderr = stderr_of(&output);
    assert!(stderr.contains("signal: 2"), "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(logged(&t), ["ssh gets no connection"]);
}

/// One login is this machine's to the server that runs the copy, and the
/// others are that one's.
#[test]
fn every_login_of_a_copy_between_servers_uses_such_a_connection() {
    let t = Tmp::new();
    let (_server, port) = listen();
    fake_ssh(&t, port, "");
    write(&t.path("source"), b"payload");
    // With the second, no other login can share the first one.
    for authentication in ["own-credentials", "full-agent"] {
        let output = syq(&t)
            .args(["cp", "--peer-auth", authentication, "--no-tcp"])
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq"), "--from", "one"])
            .arg(t.path("source"))
            .args(["--to", "two", "--as"])
            .arg(t.path("copy"))
            .capture_output()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(fs::read(t.path("copy")).unwrap(), b"payload");
        let log = logged(&t);
        assert!(log.len() > 1, "{log:?}");
        let fast = format!("syq connected to {port} nodelay True");
        assert!(log.iter().all(|line| *line == fast), "{log:?}");
        fs::remove_file(t.path("rsh.log")).unwrap();
        fs::remove_file(t.path("copy")).unwrap();
    }
}

#[test]
fn an_ssh_session_uses_such_a_connection() {
    let t = Tmp::new();
    let (server, port) = listen();
    fake_ssh(&t, port, "");
    let session = |set: &[(&str, &str)]| {
        let output = syq(&t)
            .args(["ssh", "--auth-from", "ssh", "server", "--"])
            .arg("echo output; echo error >&2; exit 17")
            .envs(set.iter().copied())
            .capture_output()
            .unwrap();
        let log = logged(&t);
        let _ = fs::remove_file(t.path("rsh.log"));
        (output, log)
    };
    let says_what_the_command_does = |output: &Output| {
        assert_eq!(output.status.code(), Some(17));
        assert_eq!(output.stdout, b"output\n");
        assert_eq!(output.stderr, b"error\n");
    };
    let fast = format!("syq connected to {port} nodelay True");
    let (output, log) = session(&[]);
    says_what_the_command_does(&output);
    assert_eq!(log, [fast.as_str()]);

    let (output, log) = session(&[("FAKE_NO_FETCH", "1")]);
    says_what_the_command_does(&output);
    assert_eq!(log, ["ssh gets no connection", "ssh connects"]);
    // It goes on for as long as with ssh, for example without a network.
    let untouched = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    let usual = socket2::SockRef::from(&untouched).tcp_keepalive_time();
    let usual = format!("the system asks after {}", usual.unwrap().as_secs());
    assert_eq!(lines_of(&t.path("rsh.log.asks")), [&*usual, "ssh asks"]);
    for signal in ["interrupted", "interrupts syq"] {
        let (output, log) = session(&[("FAKE_NO_FETCH", signal)]);
        assert_eq!(output.status.code(), Some(130), "{signal}");
        assert_eq!(log, ["ssh gets no connection"], "{signal}");
    }
    let (output, log) = session(&[("FAKE_NO_FETCH", "interrupts the question")]);
    assert_eq!(output.status.code(), Some(130));
    assert!(log.is_empty(), "{log:?}");

    fs::create_dir_all(t.runtime()).unwrap();
    assert_output_ok(&persistence_command(&t, &["on"]).run().unwrap());
    let (output, log) = session(&[]);
    says_what_the_command_does(&output);
    assert_eq!(log, [fast]);
    drop(server);
    let (output, log) = session(&[]);
    says_what_the_command_does(&output);
    assert_eq!(log, ["ssh connects"]);
}

/// The stand-in is no server, so the provider fails after the login.
#[test]
fn the_login_to_an_authorization_provider_uses_such_a_connection() {
    let t = Tmp::new();
    let (_server, port) = listen();
    fake_ssh(&t, port, "user alice");
    fs::create_dir_all(t.runtime()).unwrap();
    let _off = PersistenceOff(&t);
    let log = |set: &[(&str, &str)]| {
        let output = syq(&t)
            .args(["ssh", "--auth-from", "provider", "server"])
            .envs(set.iter().copied())
            .run()
            .unwrap();
        assert!(!output.status.success());
        let log = logged(&t);
        let _ = fs::remove_file(t.path("rsh.log"));
        log
    };
    assert_eq!(log(&[]), [format!("syq connected to {port} nodelay True")]);
    let plain = log(&[("FAKE_NO_FETCH", "1")]);
    assert_eq!(plain, ["ssh gets no connection", "ssh connects"]);
}

#[test]
fn a_receiving_connection_is_such_a_connection() {
    let t = Tmp::new();
    let (_server, port) = listen();
    fake_ssh(&t, port, "");
    fs::create_dir_all(t.runtime()).unwrap();
    fs::create_dir_all(t.path("root")).unwrap();
    let _off = PersistenceOff(&t);
    let persist = |arguments: &[&str]| {
        let output = syq(&t).arg("persist").args(arguments).run().unwrap();
        assert_output_ok(&output);
    };
    persist(&["on"]);
    let root = t.s("root");
    persist(&[
        "receive",
        "on",
        "--notify",
        "off",
        "--root",
        &root,
        "--all-connections",
    ]);
    persist(&[
        "connect",
        "server",
        "--timeout",
        "20",
        "--syq-path",
        env!("CARGO_BIN_EXE_syq"),
    ]);
    let log = logged(&t);
    let receiving = format!("syq connected to {port} nodelay True to receive");
    assert!(log.contains(&receiving), "{log:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_host_that_does_not_answer_is_soon_left_to_ssh() {
    use std::os::fd::AsRawFd as _;
    let t = Tmp::new();
    let (server, port) = listen();
    // Nobody accepts, so with a short queue later attempts get no answer.
    assert_eq!(unsafe { libc::listen(server.as_raw_fd(), 0) }, 0);
    let mut queued = Vec::new();
    while let Ok(connection) = std::net::TcpStream::connect_timeout(
        &server.local_addr().unwrap(),
        std::time::Duration::from_millis(300),
    ) {
        queued.push(connection);
    }
    let started = std::time::Instant::now();
    let log = copy(&t, &fake_ssh(&t, port, ""), &[]);
    assert!(log.iter().all(|line| line == "ssh connects"), "{log:?}");
    assert!(started.elapsed() < std::time::Duration::from_secs(30));
}
