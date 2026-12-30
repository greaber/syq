//! A login that goes on to the next command (`src/conn/kept_login.rs`).
use super::*;
use std::net::TcpListener;
use std::os::unix::process::ExitStatusExt as _;
use std::time::{Duration, Instant};

/// Stands in for OpenSSH: prints a configuration for `-G`, stays in the
/// background after a login with `ControlPersist`, and logs what each ssh
/// does. A control connection gets a byte for a session, unless the file
/// `answers` says otherwise. With the file `stays`, a login ends by itself only
/// two minutes later, when any test is over. With the file `ends-slowly`, it takes a
/// moment to end when it is told to. The remote command runs here.
const SSH: &str = r#"#!/usr/bin/env python3
import os, signal, socket, struct, subprocess, sys, time
# As OpenSSH does.
os.closerange(3, 256)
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
    if os.path.exists(root + '/logs-lookups'):
        open(root + '/lookups', 'a').write(' '.join(arguments[-2:]) + '\n')
    print('proxycommand', options.get('ProxyCommand', 'none'))
    print('proxyusefdpass', options.get('ProxyUseFdpass', 'no'))
    print('controlpath', control or 'none')
    print('controlmaster', {'yes': 'true', 'no': 'false'}.get(options.get('ControlMaster'), 'auto'))
    # Match both the platform probe and the helper upload. Either can
    # be the first setup command that needs a fresh login.
    setup = 'syq-helper-target' in arguments[-1] or 'install_umask=' in arguments[-1]
    if setup and os.path.exists(root + '/setup-config'):
        print(open(root + '/setup-config').read())
    if ' --job-guarded run ' in arguments[-1] and os.path.exists(root + '/detached-config'):
        print(open(root + '/detached-config').read())
    print(open(root + '/config').read())
    for at, word in enumerate(words):
        if word == '-i':
            print('identityfile', words[at + 1])
    sys.exit()

def log(*line):
    print(*line, file=open(root + '/' + os.environ['FAKE_SSH_LOG'], 'a'), flush=True)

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
    # A client of another ssh ends like this on a signal.
    signal.signal(signal.SIGINT, lambda *_: os._exit(255))
    log('joins' if joined else 'cannot join', '-A' * ('-A' in words))
    if not joined:
        sys.exit(255)
    status = subprocess.call(['/bin/sh', '-c', arguments[-1]])
    if os.path.exists(root + '/lingers'):
        open(root + '/lingering', 'w')
        until = time.monotonic() + 30
        while os.path.exists(root + '/lingers') and time.monotonic() < until:
            time.sleep(0.02)
    sys.exit(status)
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
                later = 120 if os.path.exists(root + '/stays') else 0
                # The test may have ended before.
                if time.monotonic() > until + later or not os.path.exists(root + '/config'):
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
                if os.path.exists(root + '/ends-slowly'):
                    time.sleep(0.3)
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
            .env("FAKE_SSH_LOG", "ssh.log")
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .env("SYQ_TEST_SSH_SCRIPT", "1")
            .env("SYQ_TEST_KEPT_LOGIN_SECONDS", "60")
            // Most of these tests are about the login alone.
            .env("SYQ_TEST_NO_KEPT_SESSION", "1")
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
        self.logged()
    }

    fn logged(&self) -> Vec<String> {
        self.logged_in("ssh.log")
    }

    fn logged_in(&self, name: &str) -> Vec<String> {
        let log = self.t.path(name);
        let lines = fs::read_to_string(&log).unwrap_or_default();
        let _ = fs::remove_file(log);
        lines.lines().map(|line| line.trim().to_owned()).collect()
    }

    /// Starts a copy from or to a pipe.
    fn piped(&self, place: &[&str]) -> std::process::Child {
        fs::create_dir_all(self.t.runtime()).unwrap();
        let mut command = self.syq(&["cp", "--no-tcp", "--no-progress"]);
        command
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args(place)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        ends_on_signals(&mut command).spawn_guarded().unwrap()
    }

    fn rsh(&self, command: &str) -> Vec<String> {
        self.copy(|syq| {
            syq.args(["--rsh", command]);
        })
    }
}

/// Whatever the test runner ignores, these end the command.
fn ends_on_signals(command: &mut Command) -> &mut Command {
    // SAFETY: signal is async-signal-safe.
    unsafe {
        command.pre_exec(|| {
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                libc::signal(signal, libc::SIG_DFL);
            }
            Ok(())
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

/// A copy from a pipe, or to one, takes over the login of any other copy, and
/// leaves it to the next. Its data goes over another session.
#[test]
fn copies_from_and_to_pipes_share_that_login() {
    let server = Server::new();
    let (source, target) = (server.t.s("source"), server.t.s("copy"));
    write(&server.t.path("source"), b"payload");
    let upload = || {
        let _ = fs::remove_file(&target);
        let mut syq = server.piped(&["--src-fd", "0", "--to", "server", "--as", &target]);
        syq.stdin.take().unwrap().write_all(b"payload").unwrap();
        assert_output_ok(&syq.wait_with_output().unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"payload");
        server.logged()
    };
    let download = || {
        let syq = server.piped(&["--from", "server", &source, "--as-fd", "1"]);
        let output = syq.wait_with_output().unwrap();
        assert_output_ok(&output);
        assert_eq!(output.stdout, b"payload");
        server.logged()
    };
    assert_eq!(upload(), [KEPT, "joins"]);
    assert_eq!(upload(), ["joins"; 2]);
    assert_eq!(download(), ["joins"; 2]);
    assert_eq!(server.copy(|_| ()), ["joins"]);
    assert_eq!(download(), ["joins"; 2]);
    // One that fails may have been interrupted, so it ends the login.
    let failing = server.piped(&["--from", "server", &server.t.s("none"), "--as-fd", "1"]);
    let output = failing.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(server.logged(), ["joins", "is told to end"]);
    assert_eq!(upload(), [KEPT, "joins"]);
}

/// Its workers can still use the login then.
#[test]
fn an_interrupted_copy_from_a_pipe_ends_its_login() {
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        let server = Server::new();
        assert_eq!(server.copy(|_| ()), [KEPT]);
        let target = server.t.s("copy");
        let mut syq = server.piped(&["--src-fd", "0", "--to", "server", "--as", &target]);
        let mut pipe = syq.stdin.take().unwrap();
        pipe.write_all(b"payload").unwrap();
        // Both sessions have begun, and the producer goes on.
        let deadline = Instant::now() + Duration::from_secs(20);
        let log = server.t.path("ssh.log");
        while fs::read_to_string(&log).map_or(0, |log| log.lines().count()) < 2 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        // When a terminal is closed, its shell and the system can both send one.
        for _ in 0..2 {
            unsafe { libc::kill(-(syq.id() as i32), signal) };
            std::thread::sleep(Duration::from_millis(1));
        }
        let output = syq.wait_with_output().unwrap();
        drop(pipe);
        let told = String::from_utf8_lossy(&output.stderr);
        if signal == libc::SIGHUP {
            assert_eq!(output.status.signal(), Some(signal), "{output:?}");
            assert_eq!(told, "");
        } else if output.status.signal() != Some(signal) {
            // Otherwise, the second signal came when all was cleaned up.
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            let told = told
                .lines()
                .any(|line| line == "syq: descriptor copy cancelled");
            assert!(told, "{output:?}");
        }
        // A worker can begin to connect just then, and that and the server can
        // say what went wrong.
        let mut log = server.logged();
        log.retain(|line| line != "another login");
        assert_eq!(log, ["joins", "joins", "is told to end"], "{output:?}");
        // A worker already starting its own login can log it even after
        // the interrupted command exits. Give the next command its own
        // log so it still has to make exactly one fresh, kept login.
        let late = server.copy(|command| {
            command.env("FAKE_SSH_LOG", "next.log");
        });
        assert!(late.iter().all(|line| line == "another login"), "{late:?}");
        assert_eq!(server.logged_in("next.log"), [KEPT]);
    }
}

/// The copy is complete, but syq still waits for its sessions to end, and they
/// do not.
#[test]
fn a_signal_ends_a_copy_from_a_pipe_whose_connections_do_not_close() {
    for signal in [libc::SIGTERM, libc::SIGHUP] {
        let server = Server::new();
        assert_eq!(server.copy(|_| ()), [KEPT]);
        write(&server.t.path("lingers"), b"");
        let target = server.t.s("copy");
        let mut syq = server.piped(&["--src-fd", "0", "--to", "server", "--as", &target]);
        syq.stdin.take().unwrap().write_all(b"payload").unwrap();
        wait_for("the end", Duration::from_secs(20), || {
            server.t.path("lingering").exists()
        });
        unsafe { libc::kill(syq.id() as i32, signal) };
        let mut status = None;
        wait_for("the end of syq", Duration::from_secs(15), || {
            status = syq.try_wait().unwrap();
            status.is_some()
        });
        let hung_up = signal == libc::SIGHUP;
        assert_eq!(status.unwrap().signal(), hung_up.then_some(signal));
        fs::remove_file(server.t.path("lingers")).unwrap();
        assert_eq!(server.logged(), ["joins", "joins", "is told to end"]);
        assert_eq!(server.copy(|_| ()), [KEPT]);
    }
}

/// How many sessions the ssh here has opened, and how many commands used one
/// that was open.
fn sessions(server: &Server) -> (usize, usize) {
    let count = |log: &str, line: &str| {
        let log = fs::read_to_string(server.t.path(log)).unwrap_or_default();
        log.lines().filter(|found| found.trim() == line).count()
    };
    (count("ssh.log", "joins"), count("sessions", "used"))
}

/// The next command finds the remote syq running. It does not wait for one to
/// start, and the one after it finds another.
#[cfg(debug_assertions)]
#[test]
fn a_session_waits_for_the_next_command() {
    let server = Server::new();
    copy_keeping_sessions(&server, "first", "60", &[]);
    for turn in 1..4 {
        // One more than were used. After commands in quick succession two can
        // wait, and then a slower one leads to no other.
        wait_for_more_sessions(&server, turn - 1);
        copy_keeping_sessions(&server, &format!("copy{turn}"), "60", &[]);
        assert_eq!(sessions(&server).1, turn);
    }
    // This one begins in another way, so it opens its own.
    wait_for_more_sessions(&server, 3);
    copy_keeping_sessions(&server, "uncompressed", "60", &["--no-compress"]);
    assert_eq!(sessions(&server).1, 3);
    let log = fs::read_to_string(server.t.path("ssh.log")).unwrap();
    assert_eq!(log.matches("logs in").count(), 1, "{log}");
}

/// The hello goes along with the command that starts a helper which syq has
/// installed.
#[cfg(debug_assertions)]
#[test]
fn an_installed_helper_waits_for_the_next_command() {
    let server = Server::new();
    let copy = |name: &str| {
        let mut command = keeping_sessions(&server, name, "60", &["--syq-path", ""]);
        let output = command.capture_output().unwrap();
        assert_output_ok(&output);
    };
    copy("first");
    // Installing it takes sessions as well.
    wait_for("a session that waited", Duration::from_secs(30), || {
        copy("next");
        sessions(&server).1 > 0
    });
}

/// A copy of more files has workers with sessions of their own, for which the
/// server may have no room beside those that wait.
#[cfg(debug_assertions)]
#[test]
fn sessions_that_wait_make_room_for_a_command_that_needs_several() {
    let server = Server::new();
    for i in 0..2100 {
        write(&server.t.path(&format!("many/{i}")), &prng(500, i));
    }
    copy_keeping_sessions(&server, "first", "60", &[]);
    wait_for_more_sessions(&server, 0);
    let mut command = server.syq(&["cp", "--no-tcp", "--srcs-in"]);
    let output = command
        .arg(server.t.path("many"))
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args(["--to", "server", "--into"])
        .arg(server.t.path("copies"))
        .env_remove("SYQ_TEST_NO_KEPT_SESSION")
        .env("SYQ_TEST_KEPT_SESSIONS", server.t.path("sessions"))
        .capture_output()
        .unwrap();
    assert_output_ok(&output);
    let log = fs::read_to_string(server.t.path("sessions")).unwrap();
    assert_eq!(log, "used\nmade room\n");
}

/// A copy of one file that leaves a session, for so long.
fn keeping_sessions(server: &Server, name: &str, seconds: &str, extra: &[&str]) -> Command {
    fs::create_dir_all(server.t.runtime()).unwrap();
    write(&server.t.path("source"), b"payload");
    let mut command = server.syq(&["cp", "--no-tcp"]);
    // An empty path stands for the installed helper.
    match extra {
        ["--syq-path", ""] => {}
        extra if extra.contains(&"--syq-path") => {
            command.args(extra);
        }
        extra => {
            command.args(["--syq-path", env!("CARGO_BIN_EXE_syq")]);
            command.args(extra);
        }
    }
    command
        .arg(server.t.path("source"))
        .args(["--to", "server", "--as"])
        .arg(server.t.path(name))
        .env("SYQ_TEST_KEPT_LOGIN_SECONDS", seconds)
        .env_remove("SYQ_TEST_NO_KEPT_SESSION")
        .env("SYQ_TEST_KEPT_SESSIONS", server.t.path("sessions"));
    command
}

#[cfg(debug_assertions)]
fn copy_keeping_sessions(server: &Server, name: &str, seconds: &str, extra: &[&str]) {
    let output = keeping_sessions(server, name, seconds, extra)
        .capture_output()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(fs::read(server.t.path(name)).unwrap(), b"payload");
}

/// If no command comes, the session, the process that keeps it and the login
/// end together, and leave nothing.
#[cfg(debug_assertions)]
#[test]
fn a_session_that_waits_ends_with_its_login() {
    let server = Server::new();
    // However long the process takes to start, it finds the login, and is what
    // ends it.
    write(&server.t.path("stays"), b"");
    copy_keeping_sessions(&server, "first", "2", &[]);
    wait_for_more_sessions(&server, 0);
    let log = server.t.path("ssh.log");
    wait_for("the end of the login", Duration::from_secs(30), || {
        fs::read_to_string(&log).unwrap().contains("is told to end")
    });
    let files = directory(&server).join("sessions");
    wait_for("the end of the process", Duration::from_secs(30), || {
        // macOS keeps them in `/tmp`, with those of other commands.
        cfg!(target_os = "macos") || fs::read_dir(&files).unwrap().count() == 0
    });
    // The next command logs in, and leaves a session again.
    copy_keeping_sessions(&server, "second", "60", &[]);
    wait_for_more_sessions(&server, 1);
    copy_keeping_sessions(&server, "third", "60", &[]);
    assert_eq!(sessions(&server).1, 1);
}

/// A session that the command took ends with the login, too.
#[cfg(debug_assertions)]
#[test]
fn an_interrupted_command_ends_the_login_of_a_session_that_waited() {
    let server = Server::new();
    remote_syq(&server, &greets(&server, "holds"));
    let program = ["--syq-path", &server.t.s("remote-syq")];
    copy_keeping_sessions(&server, "first", "60", &program);
    wait_for("the session", Duration::from_secs(30), || {
        server.t.path("greeted").exists()
    });
    let mut syq = keeping_sessions(&server, "second", "60", &program);
    syq.stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    let mut syq = ends_on_signals(&mut syq).spawn_guarded().unwrap();
    wait_for("the session to be taken", Duration::from_secs(30), || {
        sessions(&server).1 == 1
    });
    unsafe { libc::kill(-(syq.id() as i32), libc::SIGINT) };
    // By itself, it would end as well, once no answer has come for long enough.
    assert_eq!(syq.wait().unwrap().signal(), Some(libc::SIGINT));
    // It has been told by now, but may not have logged that yet.
    let log = || fs::read_to_string(server.t.path("ssh.log")).unwrap();
    wait_for("the end of the login", Duration::from_secs(30), || {
        log().contains("is told to end")
    });
    let log = log();
    assert_eq!(log.matches("logs in").count(), 1, "{log}");
    assert_eq!(log.lines().last().unwrap().trim(), "is told to end");
}

/// So does the one over which a nice copy asks for the time. That is not worth a message,
/// however long it takes syq to end its login.
#[cfg(debug_assertions)]
#[test]
fn an_interrupted_nice_copy_says_nothing_of_its_session() {
    let server = Server::new();
    fs::create_dir_all(server.t.runtime()).unwrap();
    write(&server.t.path("source"), &[42; 4 << 20]);
    let mut syq = server.syq(&["cp", "--no-tcp", "--no-compress", "--no-progress"]);
    syq.args(["--resource-limits", "bandwidth=1M,nice=100", "source"])
        .args(["--to", "server", "--as", "copy"])
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0);
    let syq = ends_on_signals(&mut syq).spawn_guarded().unwrap();
    let log = server.t.path("ssh.log");
    wait_for("a session", Duration::from_secs(30), || {
        fs::read_to_string(&log).is_ok_and(|log| log.contains("joins"))
    });
    std::thread::sleep(Duration::from_secs(1));
    write(&server.t.path("ends-slowly"), b"");
    unsafe { libc::kill(-(syq.id() as i32), libc::SIGINT) };
    let out = wait_for_child_output(syq, Duration::from_secs(30));
    assert_eq!(out.status.signal(), Some(libc::SIGINT), "{out:?}");
    let said = stderr_of(&out);
    assert!(!said.contains("cannot tell when others need"), "{said}");
}

/// That a session answered once does not mean that the server can still be
/// reached. The next command does not wait for long, and the one after it makes
/// its own login.
#[cfg(debug_assertions)]
#[test]
fn a_session_that_no_longer_answers_is_given_up() {
    let server = Server::new();
    remote_syq(&server, &greets(&server, "holds"));
    let program = ["--syq-path", &server.t.s("remote-syq")];
    copy_keeping_sessions(&server, "first", "60", &program);
    wait_for("the session", Duration::from_secs(30), || {
        server.t.path("greeted").exists()
    });
    let output = keeping_sessions(&server, "second", "60", &program)
        .env("SYQ_TEST_ANSWER_SECONDS", "2")
        .capture_output()
        .unwrap();
    assert!(!output.status.success());
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(errors.contains("the server does not answer"), "{errors}");
    let log = fs::read_to_string(server.t.path("ssh.log")).unwrap();
    assert_eq!(log.matches("logs in").count(), 1, "{log}");
    copy_keeping_sessions(&server, "third", "60", &program);
    let log = fs::read_to_string(server.t.path("ssh.log")).unwrap();
    assert_eq!(log.matches("logs in").count(), 2, "{log}");
}

/// ssh sends some variables along with each session. A session that waits has
/// those of the command before.
#[cfg(debug_assertions)]
#[test]
fn a_session_is_used_only_with_the_same_variables() {
    let server = Server::new();
    server.configure("sendenv LANG LC_*\nsendenv WORK?");
    let copy = |name: &str, variable: &str, value: &str| {
        let output = keeping_sessions(&server, name, "60", &[])
            .env(variable, value)
            .capture_output()
            .unwrap();
        assert_output_ok(&output);
        sessions(&server).1
    };
    let mut count = 0;
    let mut opened_next = || {
        count = wait_for_more_sessions(&server, count);
        // In a loop, two would wait, and the last of it opens no other.
        std::thread::sleep(Duration::from_millis(800));
    };
    assert_eq!(copy("first", "WORK1", "a"), 0);
    opened_next();
    assert_eq!(copy("same", "WORK1", "a"), 1);
    opened_next();
    // ssh does not send this one.
    assert_eq!(copy("other", "WORK", "b"), 1);
    opened_next();
    assert_eq!(copy("another", "WORK", "c"), 2);
    opened_next();
    assert_eq!(copy("changed", "WORK1", "b"), 2);
    let log = fs::read_to_string(server.t.path("ssh.log")).unwrap();
    assert_eq!(log.matches("logs in").count(), 1, "{log}");
}

/// Wait until there are more than `count`, for a moment longer, and return how
/// many there are.
fn wait_for_more_sessions(server: &Server, count: usize) -> usize {
    wait_for("a session", Duration::from_secs(30), || {
        sessions(server).0 > count
    });
    std::thread::sleep(Duration::from_millis(300));
    sessions(server).0
}

/// The process that keeps sessions has nothing open that the command was given,
/// such as a lock, or a pipe on which someone waits for the command's end.
#[cfg(debug_assertions)]
#[test]
fn what_a_command_was_given_is_closed_when_it_ends() {
    use std::os::unix::process::CommandExt as _;
    let server = Server::new();
    let (mut ours, theirs) = std::io::pipe().unwrap();
    let theirs_fd = std::os::fd::AsRawFd::as_raw_fd(&theirs);
    let mut command = keeping_sessions(&server, "first", "60", &[]);
    // SAFETY: dup2 is async-signal-safe, and nothing else uses descriptor 9 in
    // the child.
    unsafe {
        command.pre_exec(move || match libc::dup2(theirs_fd, 9) {
            -1 => Err(std::io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
    assert_output_ok(&command.capture_output().unwrap());
    drop((command, theirs));
    wait_for_more_sessions(&server, 0);
    let started = Instant::now();
    let mut nothing = Vec::new();
    std::io::Read::read_to_end(&mut ours, &mut nothing).unwrap();
    assert!(started.elapsed() < Duration::from_secs(20));
}

/// The process that keeps sessions does not end a login that a command has
/// taken meanwhile, even if that did not ask it for a session.
#[cfg(debug_assertions)]
#[test]
fn a_login_in_use_outlasts_the_process_that_keeps_sessions() {
    let server = Server::new();
    let script = format!(
        "#!/bin/sh\n[ -e '{0}/slow' ] && sleep 10\nexec '{1}' \"$@\"\n",
        server.t.s(""),
        env!("CARGO_BIN_EXE_syq")
    );
    executable(&server.t.path("slow-syq"), script.as_bytes());
    let program = ["--syq-path", &server.t.s("slow-syq")];
    // The second command begins before this has passed, and ends after that.
    copy_keeping_sessions(&server, "first", "8", &program);
    wait_for_more_sessions(&server, 0);
    write(&server.t.path("slow"), b"");
    let extra = [&program[..], &["--no-compress"]].concat();
    copy_keeping_sessions(&server, "second", "8", &extra);
    let log = fs::read_to_string(server.t.path("ssh.log")).unwrap();
    assert_eq!(log.matches("logs in").count(), 1, "{log}");
    assert!(!log.contains("is told to end"), "{log}");
}

/// Runs syq and gives it the hello. Once that is answered, it `holds` the session
/// without giving syq anything else, or `ends` it. It makes the file `greeted`
/// when it holds it, or has ended it.
#[cfg(debug_assertions)]
const GREETS: &str = r#"
import os, select, subprocess, sys
marker, then, *syq = sys.argv[1:]
syq = subprocess.Popen(syq, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
def relay(source, target, wait):
    while select.select([source], [], [], wait)[0]:
        read = os.read(source, 65536)
        if not read:
            break
        os.write(target, read)
        wait = 0.5
relay(0, syq.stdin.fileno(), 30)
relay(syq.stdout.fileno(), 1, 30)
if then == 'holds':
    open(marker, 'w').close()
    while select.select([0], [], [], 30)[0] and os.read(0, 65536):
        pass
syq.stdin.close()
syq.wait()
if then == 'ends':
    open(marker, 'w').close()
"#;

/// What `remote_syq` does with `GREETS`.
#[cfg(debug_assertions)]
fn greets(server: &Server, then: &str) -> String {
    write(&server.t.path("greets.py"), GREETS.as_bytes());
    format!(r#"exec python3 "$root/greets.py" "$root/greeted" {then} "$syq" "$@""#)
}

/// The remote syq, which does `second` instead when it is started for the
/// second time. `$syq` is the real one.
#[cfg(debug_assertions)]
fn remote_syq(server: &Server, second: &str) {
    let script = format!(
        r#"#!/bin/sh
root='{}' syq='{}'
if mkdir "$root/run1" 2>/dev/null || ! mkdir "$root/run2" 2>/dev/null; then
    exec "$syq" "$@"
fi
{second}
"#,
        server.t.s(""),
        env!("CARGO_BIN_EXE_syq")
    );
    executable(&server.t.path("remote-syq"), script.as_bytes());
}

/// A session that ended while it waited, or that the server refused, is no
/// trouble for the next command.
#[cfg(debug_assertions)]
#[test]
fn a_command_opens_its_own_session_if_none_waits() {
    // However long the next command takes to start, no other session waits.
    let copy = |server: &Server, name: &str, program: &[&str]| {
        let mut command = keeping_sessions(server, name, "60", program);
        command.env("SYQ_TEST_NO_SESSION_RETRY", "1");
        assert_output_ok(&command.capture_output().unwrap());
        assert_eq!(fs::read(server.t.path(name)).unwrap(), b"payload");
    };
    let wait_for_failure = |server: &Server| {
        wait_for("the end of the session", Duration::from_secs(30), || {
            let log = fs::read_to_string(server.t.path("sessions")).unwrap_or_default();
            log.lines().any(|line| line == "failed")
        });
    };
    // The first one ends at once, and the other one after it has greeted.
    for done in ["run2", "greeted"] {
        let server = Server::new();
        let second = match done {
            "run2" => "exit 1".to_owned(),
            _ => greets(&server, "ends"),
        };
        remote_syq(&server, &second);
        let program = ["--syq-path", &server.t.s("remote-syq")];
        copy(&server, "first", &program);
        wait_for("the session", Duration::from_secs(30), || {
            server.t.path(done).exists()
        });
        // Its ssh ends after it.
        wait_for_failure(&server);
        copy(&server, "second", &program);
        assert_eq!(sessions(&server).1, 0, "{done}");
        let log = fs::read_to_string(server.t.path("ssh.log")).unwrap();
        assert_eq!(log.matches("logs in").count(), 1, "{log}");
    }

    let server = Server::new();
    write(&server.t.path("answers"), b"n");
    copy(&server, "first", &[]);
    let log = server.t.path("ssh.log");
    wait_for("the refused session", Duration::from_secs(30), || {
        fs::read_to_string(&log).unwrap().contains("cannot join")
    });
    wait_for_failure(&server);
    fs::remove_file(server.t.path("answers")).unwrap();
    copy(&server, "second", &[]);
    assert_eq!(sessions(&server).1, 0);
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
    // What a new login would no longer accept, or only now.
    for (setting, names) in [
        ("revokedhostkeys", &["revoked"][..]),
        ("userknownhostsfile", &["hosts1", "hosts2"]),
        ("globalknownhostsfile", &["hosts3", "hosts4"]),
    ] {
        let files: Vec<_> = names.iter().map(|name| server.t.s(name)).collect();
        server.configure(&format!("{setting} {}", files.join(" ")));
        assert_eq!(server.copy(|_| ()), [KEPT], "{setting}");
        for name in names {
            write(&server.t.path(name), b"a key");
            assert_eq!(server.copy(|_| ()), [KEPT], "{name}");
            assert_eq!(server.copy(|_| ()), ["joins"], "{name}");
        }
        // Without the right to read it, ssh accepts no server or knows none.
        let unreadable = std::os::unix::fs::PermissionsExt::from_mode(0o000);
        fs::set_permissions(server.t.path(names[0]), unreadable).unwrap();
        assert_eq!(server.copy(|_| ()), [KEPT], "{setting}");
    }
    // A single file, whose directory's name ends with a space.
    let file = server.t.path("directory /hosts");
    server.configure(&format!("userknownhostsfile {}", file.display()));
    assert_eq!(server.copy(|_| ()), [KEPT]);
    write(&file, b"a key");
    assert_eq!(server.copy(|_| ()), [KEPT]);
    // On macOS, whatever is written to `/dev/null` changes its time, as with this.
    let device = server.t.path("device");
    fs::create_dir(&device).unwrap();
    server.configure(&format!("userknownhostsfile {}", device.display()));
    assert_eq!(server.copy(|_| ()), [KEPT]);
    write(&device.join("written"), b"");
    assert_eq!(server.copy(|_| ()), ["joins"]);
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
    let log = server.copy(|_| ());
    assert_eq!(log, ["cannot join", "is told to end", KEPT]);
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

/// It checks the helper before, and that login has the settings for another
/// command. OpenSSH's `Match command` can choose the user by that.
#[test]
fn a_detached_copy_uses_no_login_that_was_made_with_other_settings() {
    let server = Server::new();
    write(&server.t.path("source"), b"payload");
    fs::create_dir_all(server.t.runtime()).unwrap();
    let detached = |name: &str| {
        let mut syq = server.syq(&["cp", "--no-tcp", "--detach"]);
        syq.args(["--peer-auth", "own-credentials", "--syq-path"])
            .args([env!("CARGO_BIN_EXE_syq"), "--from", "one"])
            .arg(server.t.path("source"))
            .args(["--to", "two", "--as"])
            .arg(server.t.path(name));
        assert_output_ok(&syq.capture_output().unwrap());
        wait_for("the copy", Duration::from_secs(30), || {
            fs::read(server.t.path(name)).is_ok_and(|copy| copy == b"payload")
        });
        // The last one is the server's own.
        let mut log = server.logged();
        assert_eq!(log.pop().as_deref(), Some("another login"), "{log:?}");
        log
    };
    assert_eq!(detached("same"), [KEPT, "joins"]);
    write(&server.t.path("detached-config"), b"user operator");
    assert_eq!(detached("other"), ["joins", "is told to end", OWN]);
}

/// Such a script can look for its files in another directory.
#[test]
fn a_script_around_ssh_gets_its_options_as_they_are() {
    let server = Server::new();
    let script = format!(
        "#!/bin/sh\necho \"$*\" >> '{}'\nexec ssh \"$@\"\n",
        server.t.s("options")
    );
    executable(&server.t.path("bin/job-ssh"), script.as_bytes());
    for name in ["source", "job.conf"] {
        write(&server.t.path(name), b"");
    }
    fs::create_dir_all(server.t.runtime()).unwrap();
    let mut syq = server.syq(&["cp", "--no-tcp", "--rsh", "job-ssh -F job.conf"]);
    syq.args(["--syq-path", env!("CARGO_BIN_EXE_syq"), "source"])
        .args(["--to", "server", "--as", &server.t.s("copy")])
        .env_remove("SYQ_TEST_SSH_SCRIPT");
    assert_output_ok(&syq.capture_output().unwrap());
    let options = fs::read_to_string(server.t.path("options")).unwrap();
    assert!(options.contains("-F job.conf"), "{options}");
    assert!(!options.contains("/job.conf"), "{options}");
}

#[test]
fn installing_the_helper_goes_on_without_a_login_that_is_ending() {
    let server = Server::new();
    write(&server.t.path("answers"), b"ending");
    let log = server.copy_with_managed_helper(|_| ());
    let shared = [KEPT, "finds the login ending", "is told to end"];
    let own = ["another login", "another login", KEPT];
    assert_eq!(log, [shared, own].concat());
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
    interrupt(&Server::new(), KEPT, &["source"]);
    interrupt(&Server::new(), KEPT, &["--src-fd", "0"]);
}

/// What the signal does to its ssh does not mean that the login is of no use.
#[test]
fn an_interrupted_command_ends_a_login_it_took_over_and_makes_none() {
    for source in [&["source"][..], &["--src-fd", "0"]] {
        let server = Server::new();
        assert_eq!(server.copy(|_| ()), [KEPT]);
        interrupt(&server, "joins", source);
    }
}

/// Interrupt a command whose remote syq hangs, once its ssh has logged `ready`.
fn interrupt(server: &Server, ready: &str, source: &[&str]) {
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
        .syq(&["cp", "--no-tcp"])
        .args(source)
        .args(["--to", "server", "--as", "copy", "--syq-path"])
        .arg(&hangs)
        .stdin(Stdio::null())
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

/// Copies in a loop stay on the connection that their login has, even if the server is
/// far away and answers over TCP. It carries more at once than a new one.
#[cfg(debug_assertions)]
#[test]
fn copies_in_a_loop_stay_on_their_login() {
    let server = Server::new();
    let t = &server.t;
    fs::create_dir_all(t.runtime()).unwrap();
    let copy = |number: u64, seconds: &str| {
        write(&t.path("src/file"), &prng(1 << 20, number));
        let destination = t.s(&format!("copy{number}"));
        let output = server
            .syq(&["cp", "--srcs-in", &t.s("src"), "--to", "server", "--into"])
            .args([&destination, "--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args(["--no-udp", "--tcp-ports", EPHEMERAL_TCP_PORTS])
            .args(["--stats", "--no-progress"])
            .env("SYQ_TEST_KEPT_LOGIN_SECONDS", seconds)
            // As if it took so long to answer.
            .env("SYQ_TEST_SSH_SETUP_MS", "100")
            .run()
            .unwrap();
        assert_output_ok(&output);
        let copied = read(&t.path(&format!("copy{number}/file")));
        assert!(copied == prng(1 << 20, number));
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let line = stdout
            .lines()
            .find_map(|line| line.trim().strip_prefix("connections: "));
        line.unwrap_or_else(|| panic!("{stdout}")).to_owned()
    };
    // Two in a row are no loop yet.
    for number in 1..3 {
        let first = copy(number, "60");
        assert!(!first.starts_with("none"), "{first}");
    }
    for number in 3..5 {
        let next = copy(number, "60");
        assert_eq!(next, "none (small files sent on the control connection)");
    }
    // Its connection has been idle for longer.
    std::thread::sleep(Duration::from_millis(1100));
    let later = copy(5, "5");
    assert!(!later.starts_with("none"), "{later}");
}

/// The login has read the configuration of ssh, and what looks for a route for data need
/// not do that again. A short copy would have to wait for it.
#[cfg(debug_assertions)]
#[test]
fn a_copy_reads_the_configuration_of_ssh_for_its_login_only() {
    let server = Server::new();
    let t = &server.t;
    fs::create_dir_all(t.runtime()).unwrap();
    let lookups = |options: &[&str]| {
        let _ = fs::remove_file(t.path("lookups"));
        write(&t.path("logs-lookups"), b"");
        write(&t.path("src/file"), b"contents");
        let output = server
            .syq(&["cp", "--srcs-in", &t.s("src"), "--to", "server", "--into"])
            .args([&t.s("copy"), "--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args(options)
            .run()
            .unwrap();
        assert_output_ok(&output);
        fs::read_to_string(t.path("lookups"))
            .unwrap()
            .lines()
            .count()
    };
    let without_route = lookups(&["--no-tcp"]);
    assert!(without_route > 0);
    assert_eq!(
        lookups(&["--tcp-ports", EPHEMERAL_TCP_PORTS]),
        without_route
    );
}
