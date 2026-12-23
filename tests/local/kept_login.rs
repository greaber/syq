//! A login that goes on to the next command (`src/conn/kept_login.rs`).
use super::*;
use std::net::TcpListener;
use std::time::{Duration, Instant};

/// Stands in for OpenSSH: prints a configuration for `-G`, stays in the
/// background after a login with `ControlPersist`, and logs what each ssh
/// does. A control connection gets a byte for a session, unless the file
/// `answers` says otherwise. The remote command runs here.
const SSH: &str = r#"#!/usr/bin/env python3
import os, signal, socket, struct, subprocess, sys, time
arguments = sys.argv[1:]
options, words, control = {}, [], None
rest = iter(arguments)
for argument in rest:
    if argument == '-o':
        name, value = next(rest).split('=', 1)
        options.setdefault(name, value)
    elif argument == '-S':
        control = next(rest)
    elif argument in ('-i', '-F'):
        words += [argument, next(rest)]
    elif argument == '--':
        break
    else:
        words.append(argument)
root = os.environ['FAKE_ROOT']
if '-G' in words:
    print('proxycommand', options.get('ProxyCommand', 'none'))
    print('proxyusefdpass', options.get('ProxyUseFdpass', 'no'))
    print('controlpath', control or 'none')
    print('controlmaster', {'yes': 'true', 'no': 'false'}.get(options.get('ControlMaster'), 'auto'))
    # As with `Match command`.
    if 'syq-helper-target' in arguments[-1] and os.path.exists(root + '/setup-config'):
        print(open(root + '/setup-config').read())
    print(open(root + '/config').read())
    for at, word in enumerate(words):
        if word == '-i':
            print('identityfile', words[at + 1])
    sys.exit()

def log(*line):
    print(*line, file=open(root + '/ssh.log', 'a'), flush=True)

def fetch_connection():
    if 'ProxyCommand' not in options:
        return
    ours, theirs = socket.socketpair()
    subprocess.Popen(['/bin/sh', '-c', 'exec ' + options['ProxyCommand']], stdin=theirs, stdout=theirs)
    theirs.close()
    assert socket.recv_fds(ours, 1, 1)[1]

def ask(request):
    try:
        connection = socket.socket(socket.AF_UNIX)
        connection.connect(control)
        connection.sendall(request)
        return connection.recv(1)
    except OSError:
        return b''

master = options.get('ControlMaster')
answer = ask(b'session') if master in ('no', 'auto') and control else b''
joined = answer == b'y'
if answer == b'e':
    log('finds the login ending')
    sys.exit(255)
if joined or options.get('ProxyCommand') == 'false':
    log('joins' if joined else 'cannot join', '-A' * ('-A' in words))
    if not joined:
        sys.exit(255)
    # A client of another ssh ends like this on a signal.
    signal.signal(signal.SIGINT, lambda *_: os._exit(255))
    sys.exit(subprocess.call(['/bin/sh', '-c', arguments[-1]]))
elif master == 'yes':
    fetch_connection()
    persist = options['ControlPersist']
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(control)
    listener.listen()
    line = 'logs in', persist, os.getcwd() if persist != 'no' else ''
    waits, ready = os.pipe()
    if persist == 'no':
        log(*line)
    elif os.fork():
        os.close(ready)
        os.read(waits, 1)
    else:
        os.setsid()
        log(*line)
        os.close(ready)
        null = os.open('/dev/null', os.O_RDWR)
        for descriptor in range(3):
            os.dup2(null, descriptor)
        listener.settimeout(0.2)
        silent = []
        until = time.monotonic() + int(persist)
        while True:
            try:
                connection = listener.accept()[0]
            except TimeoutError:
                # The test may have ended before.
                if time.monotonic() > until or not os.path.exists(root + '/config'):
                    os._exit(0)
                continue
            except OSError:
                # On macOS, a client that is gone already.
                continue
            connection.settimeout(None)
            until = time.monotonic() + int(persist)
            try:
                request = connection.recv(64)
            except OSError:
                continue
            try:
                answer = open(root + '/answers').read()
            except FileNotFoundError:
                answer = 'y'
            # A hello of version 4 and a request to end, as in PROTOCOL.mux.
            if request == struct.pack('>6I', 8, 1, 4, 8, 0x10000005, 0):
                log('is told to end')
                if answer != 'never':
                    os._exit(0)
            if answer == 'never':
                silent.append(connection)
                until += 60
            else:
                if request == b'session':
                    connection.sendall(answer.encode())
                    if answer == 'ending':
                        os.remove(root + '/answers')
                connection.close()
else:
    fetch_connection()
    log('another login')
os.execv('/bin/sh', ['/bin/sh', '-c', arguments[-1]])
"#;

struct Server {
    t: Tmp,
    listener: TcpListener,
}

impl Server {
    fn new() -> Self {
        let t = Tmp::new();
        executable(&t.path("bin/ssh"), SSH.as_bytes());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Self { t, listener };
        server.configure("");
        server
    }

    fn configure(&self, line: &str) {
        let config = format!(
            "hostname 127.0.0.1
port {}
addressfamily any
canonicalizehostname false
checkhostip no
nohostauthenticationforlocalhost no
permitlocalcommand no
tcpkeepalive true
connectionattempts 1
connecttimeout none
{line}
stricthostkeychecking accept-new",
            self.listener.local_addr().unwrap().port()
        );
        write(&self.t.path("config"), config.as_bytes());
    }

    fn syq(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(arguments)
            .env("PATH", format!("{}:/usr/bin:/bin", self.t.s("bin")))
            .env("HOME", self.t.path(""))
            .env("XDG_CONFIG_HOME", self.t.path("config-home"))
            .env("TMPDIR", self.t.runtime())
            .env("XDG_RUNTIME_DIR", self.t.path("missing"))
            .env("FAKE_ROOT", self.t.path(""))
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .env("SYQ_TEST_SSH_SCRIPT", "1")
            .env("SYQ_TEST_KEPT_LOGIN_SECONDS", "60")
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("DISPLAY")
            .current_dir(self.t.path(""));
        command
    }

    /// One command, copying one file, and what each ssh did for it.
    fn copy(&self, set: impl FnOnce(&mut Command)) -> Vec<String> {
        self.copy_with_managed_helper(|syq| {
            syq.args(["--syq-path", env!("CARGO_BIN_EXE_syq")]);
            set(syq);
        })
    }

    fn copy_with_managed_helper(&self, set: impl FnOnce(&mut Command)) -> Vec<String> {
        self.log(|syq| {
            syq.arg(self.t.path("source"))
                .args(["--to", "server", "--as"])
                .arg(self.t.path("copy"));
            set(syq);
        })
    }

    fn copy_between_servers(&self) -> Vec<String> {
        self.log(|syq| {
            syq.args(["--peer-auth", "own-credentials", "--from", "one"])
                .arg(self.t.path("source"))
                .args(["--to", "two", "--as"])
                .arg(self.t.path("copy"));
        })
    }

    fn log(&self, set: impl FnOnce(&mut Command)) -> Vec<String> {
        fs::create_dir_all(self.t.runtime()).unwrap();
        write(&self.t.path("source"), b"payload");
        let _ = fs::remove_file(self.t.path("copy"));
        let mut command = self.syq(&["cp", "--no-tcp"]);
        set(&mut command);
        let output = command.capture_output().unwrap();
        assert_output_ok(&output);
        assert_eq!(fs::read(self.t.path("copy")).unwrap(), b"payload");
        let log = self.t.path("ssh.log");
        let lines = fs::read_to_string(&log).unwrap_or_default();
        let _ = fs::remove_file(log);
        lines.lines().map(|line| line.trim().to_owned()).collect()
    }

    fn rsh(&self, command: &str) -> Vec<String> {
        self.copy(|syq| {
            syq.args(["--rsh", command]);
        })
    }
}

const KEPT: &str = "logs in 60 /";
const OWN: &str = "logs in no";

#[test]
fn commands_in_a_loop_share_one_login() {
    let server = Server::new();
    assert_eq!(server.copy(|_| ()), [KEPT]);
    for _ in 0..3 {
        assert_eq!(server.copy(|_| ()), ["joins"]);
    }
    // Only the login itself is left, and no command's directory. macOS keeps
    // them in `/tmp`, with those of other commands.
    if cfg!(target_os = "linux") {
        let left = private_temporary_leftovers(&server.t.runtime());
        let logins = directory(&server).join("logins");
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(logins.ends_with(&left[0]), "{left:?}");
        assert_eq!(fs::read_dir(logins).unwrap().count(), 1);
    }
}

#[test]
fn a_command_with_other_settings_logs_in_itself() {
    let server = Server::new();
    assert_eq!(server.copy(|_| ()), [KEPT]);
    // Agent forwarding is a setting like any other.
    assert_eq!(server.rsh("ssh -A"), [KEPT]);
    assert_eq!(server.rsh("ssh -A"), ["joins -A"]);
    assert_eq!(server.rsh("ssh"), ["joins"]);
    let agent = |path: &str| {
        let path = server.t.path(path);
        server.copy(|syq| {
            syq.env("SSH_AUTH_SOCK", path);
        })
    };
    write(&server.t.path("agent1"), b"");
    write(&server.t.path("agent2"), b"");
    assert_eq!(agent("agent1"), [KEPT]);
    assert_eq!(agent("agent2"), [KEPT]);
    assert_eq!(agent("agent1"), ["joins"]);
    // A link that leads to another key, and a key that is replaced.
    let key = server.t.path("key");
    server.configure(&format!("identityfile {}", key.display()));
    for name in ["key1", "key2"] {
        write(&server.t.path(name), name.as_bytes());
        let _ = fs::remove_file(&key);
        std::os::unix::fs::symlink(name, &key).unwrap();
        assert_eq!(server.copy(|_| ()), [KEPT]);
        assert_eq!(server.copy(|_| ()), ["joins"]);
    }
    write(&server.t.path("key2"), b"another key");
    set_mtime(&server.t.path("key2"), 1_600_000_000);
    assert_eq!(server.copy(|_| ()), [KEPT]);
    // ssh also uses these without being told.
    for name in ["key.pub", "key-cert", "key-cert.pub"] {
        write(&server.t.path(name), name.as_bytes());
        assert_eq!(server.copy(|_| ()), [KEPT], "{name}");
        assert_eq!(server.copy(|_| ()), ["joins"], "{name}");
    }
    // One that ssh forwards but does not log in with.
    server.configure("identityagent none\nforwardagent yes");
    assert_eq!(agent("agent1"), [KEPT]);
    assert_eq!(agent("agent2"), [KEPT]);
    assert_eq!(agent("agent1"), ["joins"]);
    // OpenSSH forwards the display that the login was made with.
    let display = server.copy(|syq| {
        syq.env("DISPLAY", ":7");
    });
    assert_eq!(display, [KEPT]);
    server.configure("user bob");
    assert_eq!(server.copy(|_| ()), [KEPT]);
    // A link that leads to another agent than before.
    let link = server.t.path("agent");
    server.configure(&format!("identityagent {}", link.display()));
    std::os::unix::fs::symlink("agent1", &link).unwrap();
    assert_eq!(server.copy(|_| ()), [KEPT]);
    assert_eq!(server.copy(|_| ()), ["joins"]);
    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("agent2", &link).unwrap();
    assert_eq!(server.copy(|_| ()), [KEPT]);
}

/// Its output or its port forwards would go on after the command, or it
/// depends on more than `ssh -G` says.
#[test]
fn some_logins_end_with_their_command() {
    let server = Server::new();
    for _ in 0..2 {
        assert_eq!(server.rsh("ssh -v"), [OWN]);
        let debug = server.copy(|syq| {
            syq.env("SYQ_DEBUG", "1");
        });
        assert_eq!(debug, [OWN]);
    }
    // ssh knows best what these name.
    for option in ["IdentityFile=key", "IdentityAgent=SSH_AUTH_SOCK"] {
        for _ in 0..2 {
            assert_eq!(server.rsh(&format!("ssh -o {option}")), [OWN], "{option}");
        }
    }
    for line in [
        "proxyjump bastion",
        "identityfile key",
        "loglevel DEBUG",
        "remoteforward 8080 [localhost]:80",
    ] {
        server.configure(line);
        for _ in 0..2 {
            assert_eq!(server.copy(|_| ()), [OWN], "{line}");
        }
    }
}

/// The login does not run in the current directory.
#[test]
fn an_option_that_names_a_file_here_names_it_everywhere() {
    let server = Server::new();
    assert_eq!(server.rsh("ssh -i key"), [KEPT]);
    let key = server.t.s("key");
    assert_eq!(server.rsh(&format!("ssh -i {key}")), ["joins"]);
    fs::create_dir(server.t.path("there")).unwrap();
    let there = server.copy(|syq| {
        syq.args(["--rsh", "ssh -i key"])
            .current_dir(server.t.path("there"));
    });
    assert_eq!(there, [KEPT]);
}

#[test]
fn a_command_that_cannot_use_the_login_makes_its_own() {
    let server = Server::new();
    assert_eq!(server.copy(|_| ()), [KEPT]);
    write(&server.t.path("answers"), b"");
    assert_eq!(server.copy(|_| ()), ["cannot join", KEPT]);
    fs::remove_file(server.t.path("answers")).unwrap();
    assert_eq!(server.copy(|_| ()), ["joins"]);

    // The network has changed since, for instance. The command goes on even if
    // the other login does not end.
    write(&server.t.path("answers"), b"never");
    let started = Instant::now();
    let mut log = server.copy(|_| ());
    log.sort();
    assert_eq!(log, ["is told to end", KEPT]);
    let took = started.elapsed();
    // The other login ends after 60 seconds.
    assert!((20..60).contains(&took.as_secs()), "{took:?}");
}

/// Finding the helper missing, looking at the platform, installing the helper
/// and starting it.
#[test]
fn installing_the_helper_takes_no_login_of_its_own() {
    let server = Server::new();
    let log = server.copy_with_managed_helper(|_| ());
    assert_eq!(log, [KEPT, "joins", "joins", "joins"]);
    assert_eq!(server.copy_with_managed_helper(|_| ()), ["joins"]);
}

/// The server's own login, to the other one, comes last.
#[test]
fn a_copy_between_servers_installs_the_helper_on_one_login() {
    let server = Server::new();
    let between = || server.copy_between_servers();
    assert_eq!(between(), [OWN, KEPT, "joins", "joins", "another login"]);
    assert_eq!(between(), [OWN, "another login"]);
}

#[test]
fn a_copy_between_servers_uses_no_login_that_setup_made_with_other_settings() {
    let server = Server::new();
    write(&server.t.path("setup-config"), b"user installer");
    let log = server.copy_between_servers();
    let setup = ["another login", "another login"];
    let copy = [OWN, "another login"];
    assert_eq!(log, [&[OWN][..], &setup, &copy].concat());
}

#[test]
fn installing_the_helper_goes_on_without_a_login_that_is_ending() {
    let server = Server::new();
    write(&server.t.path("answers"), b"ending");
    let log = server.copy_with_managed_helper(|_| ());
    let setup = ["finds the login ending", "another login", "another login"];
    assert_eq!(log, [&[KEPT][..], &setup, &[KEPT]].concat());
}

/// ssh then connects itself, to ask about the key.
#[test]
fn a_login_to_a_host_not_known_yet_is_shared_as_well() {
    let server = Server::new();
    server.configure(&format!(
        "stricthostkeychecking ask\nuserknownhostsfile {}",
        server.t.s("no-such-file")
    ));
    let log = server.copy_with_managed_helper(|_| ());
    assert_eq!(log, [KEPT, "joins", "joins", "joins"]);
    assert_eq!(server.copy(|_| ()), ["joins"]);
}

/// By itself it would wait for the server to end the session.
#[test]
fn an_interrupted_command_ends_its_login() {
    interrupt(&Server::new(), KEPT);
}

/// What the signal does to its ssh does not mean that the login is of no use.
#[test]
fn an_interrupted_command_ends_a_login_it_took_over_and_makes_none() {
    let server = Server::new();
    assert_eq!(server.copy(|_| ()), [KEPT]);
    interrupt(&server, "joins");
}

/// Interrupt a command whose remote syq hangs, once its ssh has logged `ready`.
fn interrupt(server: &Server, ready: &str) {
    let hangs = server.t.path("hangs");
    let script = format!("#!/bin/sh\n: > {}\nexec sleep 60\n", server.t.s("hanging"));
    executable(&hangs, script.as_bytes());
    fs::create_dir_all(server.t.runtime()).unwrap();
    write(&server.t.path("source"), b"payload");
    let log = server.t.path("ssh.log");
    let until = |what: &str, done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let logged = |line: &str| {
        until(line, &|| {
            fs::read_to_string(&log).is_ok_and(|log| log.contains(line))
        })
    };
    let mut syq = server
        .syq(&["cp", "--no-tcp", "source", "--to", "server", "--as", "copy"])
        .arg("--syq-path")
        .arg(&hangs)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn_guarded()
        .unwrap();
    logged(ready);
    until("the remote syq", &|| server.t.path("hanging").exists());
    unsafe { libc::kill(-(syq.id() as i32), libc::SIGINT) };
    assert!(!syq.wait().unwrap().success());
    logged("is told to end");
    // Whatever syq started has had its time.
    std::thread::sleep(Duration::from_millis(300));
    let log = fs::read_to_string(&log).unwrap();
    let log: Vec<_> = log.lines().map(str::trim).collect();
    assert_eq!(log, [ready, "is told to end"]);
}

#[test]
fn a_login_nobody_uses_ends_after_five_seconds() {
    let server = Server::new();
    let copy = || {
        server.copy(|syq| {
            syq.env_remove("SYQ_TEST_KEPT_LOGIN_SECONDS");
        })
    };
    assert_eq!(copy(), ["logs in 5 /"]);
    std::thread::sleep(Duration::from_millis(5500));
    assert_eq!(copy(), ["logs in 5 /"]);
}

/// Where commands' own logins are. macOS has no short temporary directory.
fn directory(server: &Server) -> PathBuf {
    let parent = if cfg!(target_os = "macos") {
        PathBuf::from("/tmp")
    } else {
        server.t.runtime()
    };
    parent.join(format!("syq-persist-{}", unsafe { libc::geteuid() }))
}

#[cfg(target_os = "linux")]
#[test]
fn a_directory_that_cannot_hold_logins_does_not_stop_a_copy() {
    let server = Server::new();
    fs::create_dir_all(server.t.runtime()).unwrap();
    // As if another user had made it first.
    write(&directory(&server), b"");
    for _ in 0..2 {
        assert_eq!(server.copy(|_| ()), [OWN]);
    }
}
