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
if arguments[0] == '-G':
    print('''hostname 127.0.0.1
port {port}
addressfamily any
canonicalizehostname false
checkhostip no
nohostauthenticationforlocalhost no
permitlocalcommand no
tcpkeepalive true
connectionattempts 1
connecttimeout none
{config}''')
    sys.exit()
prefix = 'ProxyCommand='
commands = [argument[len(prefix):] for argument in arguments if argument.startswith(prefix)]
log = open(os.environ['FAKE_RSH_LOG'], 'a')
if commands:
    assert arguments[:3] == ['-o', 'ProxyUseFdpass=yes', '-o'], arguments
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

/// Copies a file with a user's shell that prints something as it starts.
fn copy(t: &Tmp, ssh: &Path) -> Output {
    write(&t.path("source"), b"payload");
    let shell = t.path("bin/shell");
    executable(&shell, b"#!/bin/sh\necho welcome\nexec /bin/sh \"$@\"\n");
    Command::new(env!("CARGO_BIN_EXE_syq"))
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
        .current_dir(t.path(""))
        .capture_output()
        .unwrap()
}

#[test]
fn a_login_uses_the_connection_syq_opened_with_nagle_off() {
    let t = Tmp::new();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let ssh = fake_ssh(&t, port, "proxycommand none");
    assert_output_ok(&copy(&t, &ssh));
    assert_eq!(fs::read(t.path("copy")).unwrap(), b"payload");
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert_eq!(
        log.lines().next(),
        Some(format!("syq connected to {port} nodelay True").as_str()),
        "{log}"
    );
}

#[test]
fn a_configured_proxy_is_left_to_ssh() {
    let t = Tmp::new();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let ssh = fake_ssh(&t, port, "proxyjump bastion");
    assert_output_ok(&copy(&t, &ssh));
    assert_eq!(fs::read(t.path("copy")).unwrap(), b"payload");
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(log.lines().all(|line| line == "ssh connects"), "{log}");
}

/// ssh then tries for itself, and says what is wrong.
#[test]
fn a_host_that_refuses_is_left_to_ssh() {
    let t = Tmp::new();
    let port = {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        server.local_addr().unwrap().port()
    };
    assert_output_ok(&copy(&t, &fake_ssh(&t, port, "")));
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(log.lines().all(|line| line == "ssh connects"), "{log}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_host_that_does_not_answer_is_soon_left_to_ssh() {
    use std::os::fd::AsRawFd as _;
    let t = Tmp::new();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    // Nobody accepts, so with a short queue later attempts get no answer.
    assert_eq!(unsafe { libc::listen(server.as_raw_fd(), 0) }, 0);
    let mut queued = Vec::new();
    while let Ok(connection) =
        std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_millis(300))
    {
        queued.push(connection);
    }
    let started = std::time::Instant::now();
    assert_output_ok(&copy(&t, &fake_ssh(&t, address.port(), "")));
    assert!(started.elapsed() < std::time::Duration::from_secs(30));
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(log.lines().all(|line| line == "ssh connects"), "{log}");
}
