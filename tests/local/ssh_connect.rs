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
import os, socket, subprocess, sys
arguments = sys.argv[1:]
prefix = 'ProxyCommand='
commands = [argument[len(prefix):] for argument in arguments if argument.startswith(prefix)]
if arguments[0] == '-G':
    if commands:
        print('proxycommand', commands[0])
        print('proxyusefdpass yes')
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
connectionattempts 1
connecttimeout none''')
    sys.exit()
log = open(os.environ['FAKE_RSH_LOG'], 'a')
if commands:
    assert arguments[:3] == ['-o', 'ProxyUseFdpass=yes', '-o'], arguments
    if 'FAKE_NO_FETCH' in os.environ:
        print('ssh gets no connection', file=log, flush=True)
        sys.exit(255)
    ours, theirs = socket.socketpair()
    helper = subprocess.Popen([os.environ['SHELL'], '-c', 'exec ' + commands[0]], stdin=theirs, stdout=theirs)
    theirs.close()
    data, descriptors, _, _ = socket.recv_fds(ours, 1, 1)
    assert descriptors, 'no connection'
    assert helper.wait() == 0
    connection = socket.socket(fileno=descriptors[0])
    nodelay = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) != 0
    print('syq connected to', connection.getpeername()[1], 'nodelay', nodelay, file=log, flush=True)
else:
    print('ssh connects', file=log, flush=True)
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
    write(&t.path("source"), b"payload");
    let shell = t.path("bin/shell");
    executable(&shell, b"#!/bin/sh\necho welcome\nexec /bin/sh \"$@\"\n");
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "source", "--to", "server", "--as"])
        .arg(t.path("copy"))
        .args(["--no-tcp", "--syq-path", env!("CARGO_BIN_EXE_syq"), "--rsh"])
        .arg(ssh)
        .env("HOME", t.path(""))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_RUNTIME_DIR", t.runtime())
        .env("SHELL", shell)
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .env("SYQ_TEST_SSH_SCRIPT", "1")
        .envs(set.iter().copied())
        .current_dir(t.path(""))
        .capture_output()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(fs::read(t.path("copy")).unwrap(), b"payload");
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    log.lines().map(str::to_owned).collect()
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
    write(&known, format!("127.0.0.1 {key}\n").as_bytes());
    let log = copy(&t, &ssh, &[]);
    assert!(log.iter().all(|line| line == "ssh connects"), "{log:?}");
    fs::remove_file(t.path("rsh.log")).unwrap();
    write(&known, format!("[127.0.0.1]:{port} {key}\n").as_bytes());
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

/// A connection that ssh cannot fetch is closed, and ssh makes its own.
#[test]
fn a_login_that_gets_no_connection_starts_again_without_one() {
    let t = Tmp::new();
    let (server, port) = listen();
    let log = copy(&t, &fake_ssh(&t, port, ""), &[("FAKE_NO_FETCH", "1")]);
    assert_eq!(log[0], "ssh gets no connection");
    assert!(log.len() > 1, "{log:?}");
    assert!(
        log[1..].iter().all(|line| line == "ssh connects"),
        "{log:?}"
    );
    let (mut connection, _) = server.accept().unwrap();
    assert_eq!(connection.read(&mut [0]).unwrap(), 0);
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
