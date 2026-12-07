//! `syq daemon`: answer NDJSON requests on stdin and stdout, or on a Unix
//! socket, so that a program running many syq commands starts syq once.
//!
//! The daemon answers `ping`, `version` and `shutdown` itself. It runs each
//! `ls`, `find`, `cp` or `rm` request in a child forked from it without exec:
//! the child continues as a newly started `syq` would after its startup, so
//! it parses the command with the ordinary parser, runs it, and exits. A
//! request's output, failure, signal handling and process-wide state stay in
//! its child; nothing it does can end the daemon or reach a later request.
//!
//! Forking without exec is safe only from a single thread, so the daemon
//! never starts one. It also leaves untouched the process-wide state that
//! commands initialize on first use (`crate::output`'s stdout flags, signal
//! listeners, caches), so each child finds that state as a new process does.

use anyhow::{bail, ensure, Context, Result};
use base64::Engine as _;
use clap::{Arg, Command};
use serde::Serialize;
use serde_json::Value;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

/// The longest request line, without its newline. A longer line is
/// answered with an error and skipped without being held in memory.
const MAX_LINE: usize = 1 << 20;
/// How much one read takes from a client or a command's output.
const READ_CHUNK: usize = 64 << 10;
/// The longest piece of a command's output line that one event carries.
const MAX_EVENT: usize = 64 << 10;
/// Clients connected at once; others wait in the listen backlog.
const MAX_CONNECTIONS: usize = 64;
/// The exit status of a request the daemon rejected as malformed, as for a
/// command-line usage error.
const USAGE_EXIT: i32 = 2;

/// Signals that stop the daemon. A signal it inherited as ignored stays
/// ignored, as a background job's does.
const TERMINATING: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

pub(crate) fn command_for_help() -> Command {
    crate::help::configure(
        Command::new("syq daemon")
            .about("Run ls, find, cp and rm requests sent as JSON lines, starting syq only once")
            .long_about("Run ls, find, cp and rm requests sent as JSON lines, starting syq only once. Requests arrive on stdin and answers leave on stdout, one JSON object per line, unless --socket names a Unix socket to listen on instead. Each command runs as `syq <op> <args>` would, in the daemon's working directory and environment, with empty input.")
            .arg(
                Arg::new("socket")
                    .long("socket")
                    .value_name("PATH")
                    .value_parser(clap::value_parser!(PathBuf))
                    .help("Listen on a new Unix socket at PATH, in a directory only you can access, instead of stdin and stdout"),
            )
            .arg(
                Arg::new("idle_timeout")
                    .long("idle-timeout")
                    .value_name("SECS")
                    .value_parser(clap::value_parser!(u64).range(1..))
                    .help("Exit after SECS seconds without a request"),
            )
            .arg(
                Arg::new("max_requests")
                    .long("max-requests")
                    .value_name("N")
                    .value_parser(clap::value_parser!(u64).range(1..))
                    .help("Exit after answering N requests"),
            ),
    )
}

/// Run `syq daemon` with `argv` from the program name on. The returned
/// status is the daemon's own; a daemon that a signal stopped ends by that
/// signal instead of returning.
pub(crate) fn run(argv: &[OsString], environment: &crate::cli::EnvironmentOptions) -> Result<i32> {
    let matches = command_for_help().try_get_matches_from(
        std::iter::once(OsString::from("syq daemon")).chain(argv.iter().skip(2).cloned()),
    )?;
    require_single_thread()?;
    let program = argv
        .first()
        .cloned()
        .unwrap_or_else(|| OsString::from("syq"));
    let null = open_null()?;
    let signals = Signals::install()?;
    let (listener, connections) = match matches.get_one::<PathBuf>("socket") {
        Some(path) => (Some(Listener::bind(path)?), Vec::new()),
        None => (None, vec![Connection::stdio(&null)?]),
    };
    let mut daemon = Daemon {
        program,
        environment,
        null,
        signals,
        listener,
        connections,
        next: 0,
        idle_timeout: matches
            .get_one::<u64>("idle_timeout")
            .map(|seconds| Duration::from_secs(*seconds)),
        max_requests: matches.get_one::<u64>("max_requests").copied(),
        answered: 0,
        last_request: Instant::now(),
        stop: None,
    };
    let stop = daemon.serve()?;
    // Removes the socket before a signal ends the process.
    drop(daemon.listener.take());
    if let Stop::Signal(signal) = stop {
        daemon.signals.end_by(signal);
        return Ok(128 + signal);
    }
    Ok(0)
}

/// /dev/null, above the standard streams. A standard stream the daemon
/// started without becomes /dev/null too, so that no descriptor the daemon
/// opens later lands on one and is replaced when a command's streams are
/// put in place.
fn open_null() -> Result<File> {
    let null = File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .context("open /dev/null")?;
    for fd in 0..3 {
        // SAFETY: F_GETFD only asks whether fd is open; dup2 fills a closed
        // standard stream.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0
            && unsafe { libc::dup2(null.as_raw_fd(), fd) } != fd
        {
            return Err(io::Error::last_os_error()).context("open a missing standard stream");
        }
    }
    if null.as_raw_fd() > 2 {
        return Ok(null);
    }
    // It took the place of a missing standard stream, which it stays.
    let stream = null.into_raw_fd();
    Ok(File::from(duplicate(stream).context("copy /dev/null")?))
}

/// Fork without exec copies only the calling thread; another thread could
/// hold a lock that the child then waits on forever.
fn require_single_thread() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let threads = fs::read_dir("/proc/self/task")
            .context("count this process's threads")?
            .count();
        ensure!(threads == 1, "syq daemon started with {threads} threads");
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Stop {
    /// End of input, a `shutdown` request, or a limit: exit successfully.
    Finished,
    /// A signal that ends the daemon once the running request has ended.
    Signal(libc::c_int),
}

struct Daemon<'a> {
    program: OsString,
    environment: &'a crate::cli::EnvironmentOptions,
    /// Each command's stdin.
    null: File,
    signals: Signals,
    listener: Option<Listener>,
    connections: Vec<Connection>,
    /// The connection whose requests are considered first next time, so
    /// that clients take turns.
    next: usize,
    idle_timeout: Option<Duration>,
    max_requests: Option<u64>,
    answered: u64,
    last_request: Instant,
    stop: Option<Stop>,
}

impl Daemon<'_> {
    fn serve(&mut self) -> Result<Stop> {
        loop {
            if let Some(signal) = self.signals.termination() {
                return Ok(Stop::Signal(signal));
            }
            if let Some(stop) = self.stop {
                return Ok(stop);
            }
            if let Some((index, line)) = self.next_line() {
                self.answer(index, line);
                self.last_request = Instant::now();
                if self
                    .max_requests
                    .is_some_and(|limit| self.answered >= limit)
                {
                    self.stop.get_or_insert(Stop::Finished);
                }
                continue;
            }
            self.connections.retain(|connection| !connection.finished());
            if self.listener.is_none() && self.connections.is_empty() {
                return Ok(Stop::Finished);
            }
            let timeout = match self.idle_timeout {
                Some(limit) => match limit.checked_sub(self.last_request.elapsed()) {
                    Some(left) if !left.is_zero() => Some(left),
                    _ => return Ok(Stop::Finished),
                },
                None => None,
            };
            self.wait(timeout)?;
        }
    }

    /// The next request line, taking clients in turn. Blank lines are
    /// skipped.
    fn next_line(&mut self) -> Option<(usize, Line)> {
        let count = self.connections.len();
        for offset in 0..count {
            let index = (self.next + offset) % count;
            while let Some(line) = self.connections[index].take_line() {
                if matches!(&line, Line::Request(bytes) if bytes.iter().all(u8::is_ascii_whitespace))
                {
                    continue;
                }
                self.next = index + 1;
                return Some((index, line));
            }
        }
        None
    }

    /// Wait for a client, a client's input, or a signal, then take what
    /// arrived.
    fn wait(&mut self, timeout: Option<Duration>) -> Result<()> {
        let mut descriptors = vec![readable(self.signals.wake.as_raw_fd())];
        let listening = self
            .listener
            .as_ref()
            .filter(|_| self.connections.len() < MAX_CONNECTIONS);
        if let Some(listener) = listening {
            descriptors.push(readable(listener.listener.as_raw_fd()));
        }
        let first_connection = descriptors.len();
        let waiting: Vec<usize> = (0..self.connections.len())
            .filter(|&index| !self.connections[index].input_ended)
            .collect();
        descriptors.extend(
            waiting
                .iter()
                .map(|&index| readable(self.connections[index].input.as_raw_fd())),
        );
        if !poll(&mut descriptors, timeout)? {
            return Ok(());
        }
        if descriptors[0].revents != 0 {
            self.signals.drain();
        }
        if listening.is_some() && descriptors[1].revents != 0 {
            self.accept()?;
        }
        for (position, &index) in waiting.iter().enumerate() {
            if descriptors[first_connection + position].revents != 0 {
                self.connections[index].fill();
            }
        }
        Ok(())
    }

    fn accept(&mut self) -> Result<()> {
        let Some(listener) = &self.listener else {
            return Ok(());
        };
        while self.connections.len() < MAX_CONNECTIONS {
            match listener.accept()? {
                Some(stream) => self.connections.push(Connection::socket(stream)?),
                None => break,
            }
        }
        Ok(())
    }

    fn answer(&mut self, index: usize, line: Line) {
        self.answered += 1;
        let request = match line {
            Line::TooLong => Err(Rejected::new(
                Value::Null,
                format!("request line is longer than {MAX_LINE} bytes"),
            )),
            Line::Request(bytes) => Request::parse(&bytes),
        };
        let request = match request {
            Ok(request) => request,
            Err(rejected) => {
                let reply = Outcome::failed(&rejected.id, USAGE_EXIT, rejected.error);
                self.connections[index].send_line(&reply);
                return;
            }
        };
        match request.op {
            Op::Ping => self.connections[index].send_line(&Outcome::success(&request.id)),
            Op::Version => self.connections[index].send_line(&Outcome {
                version: Some(crate::identity::version()),
                ..Outcome::success(&request.id)
            }),
            Op::Shutdown => {
                self.connections[index].send_line(&Outcome::success(&request.id));
                self.stop.get_or_insert(Stop::Finished);
            }
            Op::Command(name) => {
                let outcome = self.run_command(index, &request.id, name, request.args);
                self.connections[index].send_line(&outcome);
            }
        }
        // Nobody reads a daemon whose stdout failed.
        if self.listener.is_none() && self.connections[index].output_failed {
            self.stop.get_or_insert(Stop::Finished);
        }
    }

    /// Run `syq <name> <args>` in a child and pass its output on as events.
    fn run_command<'id>(
        &mut self,
        index: usize,
        id: &'id Value,
        name: &'static str,
        args: Vec<OsString>,
    ) -> Outcome<'id> {
        let mut argv = Vec::with_capacity(args.len() + 2);
        argv.push(self.program.clone());
        argv.push(OsString::from(name));
        argv.extend(args);
        let mut child = match self.start(argv) {
            Ok(child) => child,
            Err(error) => {
                return Outcome::failed(id, 1, format!("could not start syq {name}: {error:#}"))
            }
        };
        let connection = &mut self.connections[index];
        let mut forwarded = false;
        let status = loop {
            if let Some(signal) = self.signals.termination() {
                if !forwarded {
                    // The command ends as it would for this signal; the
                    // daemon then stops after answering.
                    // SAFETY: kill only sends a signal to the unreaped child.
                    unsafe { libc::kill(child.pid, signal) };
                    forwarded = true;
                }
            }
            if self.signals.take_child_exit() {
                if let Some(status) = child.try_wait() {
                    child.drain(id, connection);
                    break status;
                }
            }
            let mut descriptors = vec![readable(self.signals.wake.as_raw_fd())];
            let streams: Vec<usize> = (0..2).filter(|&n| child.streams[n].is_some()).collect();
            descriptors.extend(
                streams
                    .iter()
                    .map(|&n| readable(child.streams[n].as_ref().unwrap().pipe.as_raw_fd())),
            );
            match poll(&mut descriptors, None) {
                Ok(_) => {}
                Err(error) => {
                    // Without poll the command's output cannot be taken;
                    // end it rather than leave it blocked on a full pipe.
                    // SAFETY: as above.
                    unsafe { libc::kill(child.pid, libc::SIGKILL) };
                    let _ = child.wait();
                    return Outcome::failed(id, 1, format!("wait for syq {name}: {error:#}"));
                }
            }
            if descriptors[0].revents != 0 {
                self.signals.drain();
            }
            for (position, &n) in streams.iter().enumerate() {
                if descriptors[position + 1].revents != 0 {
                    child.read(n, id, connection, false);
                }
            }
        };
        // The command's own messages have reached the client as stderr
        // events; the result only says how it ended.
        match status {
            Exited::Code(0) => Outcome::success(id),
            Exited::Code(code) => {
                Outcome::failed(id, code, format!("syq {name} exited with status {code}"))
            }
            Exited::Signal(signal) => Outcome::failed(
                id,
                128 + signal,
                format!("syq {name} was ended by signal {signal}"),
            ),
        }
    }

    /// Fork a child that runs `argv` as a new syq would, with empty input
    /// and its output on two pipes.
    fn start(&self, argv: Vec<OsString>) -> io::Result<Running> {
        #[cfg(debug_assertions)]
        require_single_thread().map_err(io::Error::other)?;
        let (stdout, stdout_write) = pipe()?;
        let (stderr, stderr_write) = pipe()?;
        let blocked = self.signals.block()?;
        // SAFETY: this process has one thread (`require_single_thread`), so
        // no lock is held across the fork. The child resets what it inherits
        // and runs the command without returning here.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            self.signals.restore_in_child(&blocked);
            self.enter_child(argv, &stdout_write, &stderr_write);
        }
        let forked = io::Error::last_os_error();
        self.signals.unblock(&blocked);
        if pid < 0 {
            return Err(forked);
        }
        drop((stdout_write, stderr_write));
        for pipe in [&stdout, &stderr] {
            set_nonblocking(pipe.as_raw_fd())?;
        }
        Ok(Running {
            pid,
            streams: [
                Some(Stream::new("stdout", stdout)),
                Some(Stream::new("stderr", stderr)),
            ],
        })
    }

    /// In the forked child: put the command's streams in place, close
    /// every other descriptor, and run the command.
    fn enter_child(&self, argv: Vec<OsString>, stdout: &OwnedFd, stderr: &OwnedFd) -> ! {
        let placed = [
            (self.null.as_raw_fd(), 0),
            (stdout.as_raw_fd(), 1),
            (stderr.as_raw_fd(), 2),
        ]
        .into_iter()
        .all(|(from, to)| unsafe { libc::dup2(from, to) } == to);
        if !placed || close_from(3).is_err() {
            let message = b"syq daemon: could not prepare the command's descriptors\n";
            unsafe {
                libc::write(2, message.as_ptr().cast(), message.len());
                libc::_exit(1);
            }
        }
        let environment = self.environment;
        let code = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::run_command(argv, environment)
        })) {
            Ok(()) => 0,
            // Rust's status for a panic that ends the main thread.
            Err(_) => 101,
        };
        crate::output::exit(code)
    }
}

fn readable(fd: RawFd) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}

/// Wait for `descriptors`, for at most `timeout` (None: no limit). False
/// when the wait ended without anything ready, as on a signal.
fn poll(descriptors: &mut [libc::pollfd], timeout: Option<Duration>) -> io::Result<bool> {
    // Round up, so that a wait never ends just before it is due.
    let millis = timeout.map_or(-1, |timeout| {
        timeout.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as libc::c_int
    });
    // SAFETY: descriptors is a live slice of initialized pollfd entries.
    let ready = unsafe {
        libc::poll(
            descriptors.as_mut_ptr(),
            descriptors.len() as libc::nfds_t,
            millis,
        )
    };
    if ready < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(error);
    }
    Ok(ready > 0)
}

fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: fds has room for the two descriptors pipe returns.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe just opened both descriptors, and nothing else owns them.
    let fds = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // The daemon starts no program, so close-on-exec only keeps these from
    // a program that a command starts before it closes them.
    for fd in [&fds.0, &fds.1] {
        set_cloexec(fd.as_raw_fd())?;
    }
    Ok(fds)
}

fn set_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl only changes the flags of a descriptor this process owns.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl only reads and changes a descriptor's status flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A copy of `fd` above the standard streams, closed on exec.
fn duplicate(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: F_DUPFD_CLOEXEC returns a new descriptor that this process owns.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor was just created and has no other owner.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

/// Close every descriptor from `first` up. In a forked child this keeps a
/// command away from the daemon's socket, its other clients and its own
/// protocol streams.
fn close_from(first: RawFd) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: close_range only closes descriptors, and nothing in this
        // single-threaded child uses the ones above `first` again.
        if unsafe {
            libc::syscall(
                libc::SYS_close_range,
                first as libc::c_uint,
                libc::c_uint::MAX,
                0,
            )
        } == 0
        {
            return Ok(());
        }
    }
    let listing = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    let open: Vec<RawFd> = fs::read_dir(listing)?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .filter(|&fd| fd >= first)
        .collect();
    for fd in open {
        // SAFETY: as above; the listing's own descriptor is already closed.
        unsafe { libc::close(fd) };
    }
    Ok(())
}

/// One complete request line, or the report that one was too long.
#[derive(Debug, PartialEq)]
enum Line {
    Request(Vec<u8>),
    TooLong,
}

/// A client: the daemon's stdin and stdout, or one socket connection.
struct Connection {
    input: File,
    output: File,
    /// Input not yet taken as lines. At most one line longer than
    /// `MAX_LINE` plus one read is held.
    buffer: Vec<u8>,
    /// How much of `buffer` is known to hold no newline.
    scanned: usize,
    /// Input is skipped up to the next newline, after a line that was too
    /// long.
    skipping: bool,
    input_ended: bool,
    output_failed: bool,
}

impl Connection {
    /// The daemon's own stdin and stdout. Their descriptors move above the
    /// standard streams, which become /dev/null, so that nothing else this
    /// process reads or writes can disturb the requests and replies.
    fn stdio(null: &File) -> Result<Self> {
        let input = duplicate(0).context("take stdin")?;
        let output = duplicate(1).context("take stdout")?;
        for to in [0, 1] {
            // SAFETY: dup2 replaces a standard stream this process owns.
            if unsafe { libc::dup2(null.as_raw_fd(), to) } != to {
                return Err(io::Error::last_os_error()).context("move the standard streams");
            }
        }
        Ok(Self::new(File::from(input), File::from(output)))
    }

    fn socket(stream: UnixStream) -> Result<Self> {
        let output = stream.try_clone().context("copy a client's socket")?;
        Ok(Self::new(
            File::from(OwnedFd::from(stream)),
            File::from(OwnedFd::from(output)),
        ))
    }

    fn new(input: File, output: File) -> Self {
        Self {
            input,
            output,
            buffer: Vec::new(),
            scanned: 0,
            skipping: false,
            input_ended: false,
            output_failed: false,
        }
    }

    /// Whether this client has nothing more to send or to receive.
    fn finished(&self) -> bool {
        self.output_failed || (self.input_ended && self.buffer.is_empty())
    }

    /// Take one read of input. Called after poll reports it ready, so the
    /// read does not block.
    fn fill(&mut self) {
        let start = self.buffer.len();
        self.buffer.resize(start + READ_CHUNK, 0);
        let read = loop {
            match self.input.read(&mut self.buffer[start..]) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                other => break other,
            }
        };
        match read {
            Ok(count) => {
                self.buffer.truncate(start + count);
                self.input_ended = count == 0;
            }
            Err(_) => {
                self.buffer.truncate(start);
                self.input_ended = true;
            }
        }
    }

    fn take_line(&mut self) -> Option<Line> {
        loop {
            let newline = self.buffer[self.scanned..]
                .iter()
                .position(|&byte| byte == b'\n')
                .map(|position| self.scanned + position);
            let Some(end) = newline else {
                self.scanned = self.buffer.len();
                if self.skipping {
                    self.buffer.clear();
                    self.scanned = 0;
                    return None;
                }
                if self.buffer.len() > MAX_LINE {
                    self.buffer.clear();
                    self.scanned = 0;
                    self.skipping = true;
                    return Some(Line::TooLong);
                }
                if self.input_ended && !self.buffer.is_empty() {
                    self.scanned = 0;
                    return Some(Line::Request(std::mem::take(&mut self.buffer)));
                }
                return None;
            };
            let mut line: Vec<u8> = self.buffer.drain(..=end).collect();
            self.scanned = 0;
            line.pop();
            if std::mem::take(&mut self.skipping) {
                continue;
            }
            if line.len() > MAX_LINE {
                return Some(Line::TooLong);
            }
            return Some(Line::Request(line));
        }
    }

    /// Write `lines`, which end with newlines. After a failure, as when the
    /// client has gone, further replies to it are dropped.
    fn send(&mut self, lines: &[u8]) {
        if self.output_failed || lines.is_empty() {
            return;
        }
        if self.output.write_all(lines).is_err() {
            self.output_failed = true;
        }
    }

    fn send_line(&mut self, reply: &impl Serialize) {
        let mut line = serde_json::to_vec(reply).expect("replies serialize");
        line.push(b'\n');
        self.send(&line);
    }
}

/// A Unix socket the daemon created and listens on, removed when dropped
/// unless something else has replaced it.
struct Listener {
    listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
}

impl Listener {
    /// Listen on a new socket at `path`, never replacing anything there.
    /// The socket's directory must be accessible only to this user, so no
    /// one else can reach the socket even before its mode is set.
    fn bind(path: &Path) -> Result<Self> {
        let directory = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let metadata = fs::metadata(directory)
            .with_context(|| format!("inspect the socket's directory {}", directory.display()))?;
        // SAFETY: geteuid has no preconditions.
        let user = unsafe { libc::geteuid() };
        ensure!(
            metadata.is_dir() && metadata.uid() == user && metadata.mode() & 0o077 == 0,
            "{} must be a directory that you own and that no one else can access \
             (mode 700), such as $XDG_RUNTIME_DIR",
            directory.display()
        );
        // SAFETY: umask only swaps the process's creation mask; this process
        // has one thread, so nothing else creates files meanwhile.
        let previous = unsafe { libc::umask(0o177) };
        let bound = UnixListener::bind(path);
        unsafe { libc::umask(previous) };
        let listener = match bound {
            Ok(listener) => listener,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => bail!(
                "{} already exists; remove it if no syq daemon is using it",
                path.display()
            ),
            Err(error) => {
                return Err(error).with_context(|| format!("listen on {}", path.display()))
            }
        };
        let created = fs::symlink_metadata(path)
            .with_context(|| format!("inspect the new socket {}", path.display()))?;
        let listener = Self {
            listener,
            path: path.to_path_buf(),
            identity: (created.dev(), created.ino()),
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restrict {}", path.display()))?;
        listener.listener.set_nonblocking(true)?;
        Ok(listener)
    }

    /// The next waiting client, if any. A client running as another user
    /// is disconnected unanswered.
    fn accept(&self) -> Result<Option<UnixStream>> {
        // SAFETY: geteuid has no preconditions.
        self.accept_from(unsafe { libc::geteuid() })
    }

    /// The next waiting client that runs as `user`, if any.
    fn accept_from(&self, user: libc::uid_t) -> Result<Option<UnixStream>> {
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => match crate::sys::peer_uid(&stream) {
                    Ok(peer) if peer == user => {
                        // BSD sockets inherit the listener's non-blocking mode.
                        stream.set_nonblocking(false)?;
                        return Ok(Some(stream));
                    }
                    Ok(peer) => crate::output::diagnostic!(
                        "syq daemon: refused a connection from user ID {peer}"
                    ),
                    Err(error) => crate::output::diagnostic!(
                        "syq daemon: refused a connection whose user is unknown: {error}"
                    ),
                },
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                // A client that gave up while waiting is not the daemon's
                // failure.
                Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("accept on {}", self.path.display()))
                }
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let ours = fs::symlink_metadata(&self.path)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == self.identity);
        if ours {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// The signal that ended the daemon's wait, kept until it is handled.
static TERMINATION: AtomicI32 = AtomicI32::new(0);
static CHILD_EXITED: AtomicBool = AtomicBool::new(false);
/// Where the handler writes to wake the daemon's poll.
static WAKE: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_signal(signal: libc::c_int) {
    let errno = crate::sys::get_errno();
    if signal == libc::SIGCHLD {
        CHILD_EXITED.store(true, Ordering::SeqCst);
    } else {
        let _ = TERMINATION.compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst);
    }
    let fd = WAKE.load(Ordering::SeqCst);
    if fd >= 0 {
        // SAFETY: write is async-signal-safe; a full pipe already wakes poll.
        unsafe { libc::write(fd, [0u8].as_ptr().cast(), 1) };
    }
    crate::sys::set_errno(errno);
}

/// The daemon's signal handlers, with the dispositions they replaced so
/// that each command starts with the ones the daemon inherited.
struct Signals {
    wake: OwnedFd,
    _wake_write: OwnedFd,
    previous: Vec<(libc::c_int, libc::sigaction)>,
}

impl Signals {
    fn install() -> Result<Self> {
        let (wake, wake_write) = pipe().context("create the daemon's signal pipe")?;
        set_nonblocking(wake.as_raw_fd())?;
        set_nonblocking(wake_write.as_raw_fd())?;
        WAKE.store(wake_write.as_raw_fd(), Ordering::SeqCst);
        let mut previous = Vec::new();
        for signal in TERMINATING.into_iter().chain([libc::SIGCHLD]) {
            // SAFETY: sigaction with a null new action only reads the
            // current one into `current`.
            let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(signal, std::ptr::null(), &mut current) } != 0 {
                return Err(io::Error::last_os_error()).context("read a signal's action");
            }
            if signal != libc::SIGCHLD && current.sa_sigaction == libc::SIG_IGN {
                continue;
            }
            // SAFETY: the action is fully initialized; its handler only
            // stores atomics and writes to a pipe.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART
                | if signal == libc::SIGCHLD {
                    libc::SA_NOCLDSTOP
                } else {
                    0
                };
            unsafe { libc::sigemptyset(&mut action.sa_mask) };
            if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
                return Err(io::Error::last_os_error()).context("handle a signal");
            }
            previous.push((signal, current));
        }
        Ok(Self {
            wake,
            _wake_write: wake_write,
            previous,
        })
    }

    fn termination(&self) -> Option<libc::c_int> {
        Some(TERMINATION.load(Ordering::SeqCst)).filter(|&signal| signal != 0)
    }

    fn take_child_exit(&self) -> bool {
        CHILD_EXITED.swap(false, Ordering::SeqCst)
    }

    fn drain(&self) {
        let mut buffer = [0u8; 64];
        // SAFETY: the buffer is live and the pipe is non-blocking.
        while unsafe { libc::read(self.wake.as_raw_fd(), buffer.as_mut_ptr().cast(), 64) } > 0 {}
    }

    /// Block the handled signals around a fork, so that the child cannot
    /// run the daemon's handler before it restores its own actions.
    fn block(&self) -> io::Result<libc::sigset_t> {
        // SAFETY: both sets are initialized before use.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for (signal, _) in &self.previous {
                libc::sigaddset(&mut set, *signal);
            }
            let mut old: libc::sigset_t = std::mem::zeroed();
            let result = libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old);
            if result != 0 {
                return Err(io::Error::from_raw_os_error(result));
            }
            Ok(old)
        }
    }

    fn unblock(&self, old: &libc::sigset_t) {
        // SAFETY: old is the mask `block` saved.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, old, std::ptr::null_mut()) };
    }

    /// In a forked child: give back the actions the daemon replaced, then
    /// the signal mask.
    fn restore_in_child(&self, old: &libc::sigset_t) {
        WAKE.store(-1, Ordering::SeqCst);
        for (signal, action) in &self.previous {
            // SAFETY: action is the one sigaction reported for this signal.
            unsafe { libc::sigaction(*signal, action, std::ptr::null_mut()) };
        }
        self.unblock(old);
    }

    /// End the process by `signal`, as it would have ended without the
    /// daemon's handler.
    fn end_by(&self, signal: libc::c_int) {
        if let Some((_, action)) = self.previous.iter().find(|(handled, _)| *handled == signal) {
            // SAFETY: as in restore_in_child; then the signal is delivered to
            // this thread with its original action.
            unsafe {
                libc::sigaction(signal, action, std::ptr::null_mut());
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, signal);
                libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
                libc::raise(signal);
            }
        }
    }
}

/// How a command's process ended.
#[derive(Clone, Copy, Debug)]
enum Exited {
    Code(i32),
    Signal(i32),
}

/// One of a running command's output streams.
struct Stream {
    name: &'static str,
    pipe: File,
    /// Output after the last complete line.
    partial: Vec<u8>,
}

/// What one read from a command's output found.
#[derive(PartialEq)]
enum Took {
    Data,
    /// Nothing waiting now.
    Empty,
    /// The end of the stream, or an error that ends it.
    End,
}

impl Stream {
    fn new(name: &'static str, pipe: OwnedFd) -> Self {
        Self {
            name,
            pipe: File::from(pipe),
            partial: Vec::new(),
        }
    }

    fn read_once(&mut self) -> Took {
        let start = self.partial.len();
        self.partial.resize(start + READ_CHUNK, 0);
        loop {
            match self.pipe.read(&mut self.partial[start..]) {
                Ok(count) => {
                    self.partial.truncate(start + count);
                    return if count == 0 { Took::End } else { Took::Data };
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    self.partial.truncate(start);
                    return if error.kind() == io::ErrorKind::WouldBlock {
                        Took::Empty
                    } else {
                        Took::End
                    };
                }
            }
        }
    }

    /// Append an event for each complete line, keeping a last partial line
    /// unless `end` says no more output follows. A line longer than
    /// `MAX_EVENT` goes in pieces.
    fn take_events(&mut self, id: &Value, end: bool, events: &mut Vec<u8>) {
        let mut start = 0;
        while start < self.partial.len() {
            let rest = &self.partial[start..];
            let piece = match rest.iter().position(|&byte| byte == b'\n') {
                Some(newline) if newline < MAX_EVENT => newline + 1,
                _ if rest.len() >= MAX_EVENT => MAX_EVENT,
                _ if end => rest.len(),
                _ => break,
            };
            write_event(events, id, self.name, &rest[..piece]);
            start += piece;
        }
        self.partial.drain(..start);
    }
}

/// A forked command and its output pipes.
struct Running {
    pid: libc::pid_t,
    /// stdout and stderr, each until its end.
    streams: [Option<Stream>; 2],
}

impl Running {
    /// Read stream `n` once and send its complete lines as events. With
    /// `until_empty`, read until nothing more is waiting, then send what is
    /// left of a last line and close the stream.
    fn read(&mut self, n: usize, id: &Value, connection: &mut Connection, until_empty: bool) {
        let Some(stream) = &mut self.streams[n] else {
            return;
        };
        let end = loop {
            let read = stream.read_once();
            let end = read == Took::End || (until_empty && read == Took::Empty);
            // Pass output on as it arrives, so that a client that reads
            // slowly holds the command back instead of filling the daemon.
            let mut events = Vec::new();
            stream.take_events(id, end, &mut events);
            connection.send(&events);
            if end || !until_empty {
                break end;
            }
        };
        if end {
            self.streams[n] = None;
        }
    }

    /// After the command exited: send what remains in both pipes. A process
    /// it left behind may still hold them open; its later output is not
    /// part of the request.
    fn drain(&mut self, id: &Value, connection: &mut Connection) {
        for n in 0..2 {
            self.read(n, id, connection, true);
        }
    }

    fn try_wait(&mut self) -> Option<Exited> {
        self.wait_with(libc::WNOHANG)
    }

    fn wait(&mut self) -> Option<Exited> {
        self.wait_with(0)
    }

    fn wait_with(&mut self, flags: libc::c_int) -> Option<Exited> {
        let mut status = 0;
        loop {
            // SAFETY: status is a live integer for waitpid to fill.
            let result = unsafe { libc::waitpid(self.pid, &mut status, flags) };
            if result == self.pid {
                break;
            }
            if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        Some(if libc::WIFSIGNALED(status) {
            Exited::Signal(libc::WTERMSIG(status))
        } else {
            Exited::Code(libc::WEXITSTATUS(status))
        })
    }
}

#[derive(Serialize)]
struct Event<'a> {
    id: &'a Value,
    #[serde(rename = "type")]
    kind: &'static str,
    stream: &'static str,
    encoding: &'static str,
    data: std::borrow::Cow<'a, str>,
}

fn write_event(events: &mut Vec<u8>, id: &Value, stream: &'static str, data: &[u8]) {
    let (encoding, data) = match std::str::from_utf8(data) {
        Ok(text) => ("utf-8", std::borrow::Cow::Borrowed(text)),
        Err(_) => (
            "base64",
            std::borrow::Cow::Owned(base64::engine::general_purpose::STANDARD.encode(data)),
        ),
    };
    let event = Event {
        id,
        kind: "event",
        stream,
        encoding,
        data,
    };
    serde_json::to_writer(&mut *events, &event).expect("events serialize");
    events.push(b'\n');
}

/// The single reply that ends every request.
#[derive(Serialize)]
struct Outcome<'a> {
    id: &'a Value,
    #[serde(rename = "type")]
    kind: &'static str,
    ok: bool,
    exit_code: i32,
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'static str>,
}

impl<'a> Outcome<'a> {
    fn success(id: &'a Value) -> Self {
        Self {
            id,
            kind: "result",
            ok: true,
            exit_code: 0,
            error: None,
            version: None,
        }
    }

    fn failed(id: &'a Value, exit_code: i32, error: String) -> Self {
        Self {
            ok: false,
            exit_code,
            error: Some(error),
            ..Self::success(id)
        }
    }
}

#[derive(Debug, PartialEq)]
enum Op {
    Ping,
    Version,
    Shutdown,
    Command(&'static str),
}

impl Op {
    fn name(&self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::Version => "version",
            Self::Shutdown => "shutdown",
            Self::Command(name) => name,
        }
    }
}

#[derive(Debug)]
struct Request {
    /// The client's id, a string or a non-negative integer, returned as
    /// given in every reply.
    id: Value,
    op: Op,
    args: Vec<OsString>,
}

/// A request the daemon cannot run, with the id to answer it under: null
/// when the request has no usable id.
#[derive(Debug)]
struct Rejected {
    id: Value,
    error: String,
}

impl Rejected {
    fn new(id: Value, error: String) -> Self {
        Self { id, error }
    }
}

impl Request {
    fn parse(line: &[u8]) -> Result<Self, Rejected> {
        let value: Value = serde_json::from_slice(line)
            .map_err(|error| Rejected::new(Value::Null, format!("malformed request: {error}")))?;
        let Value::Object(mut fields) = value else {
            return Err(Rejected::new(
                Value::Null,
                "a request must be a JSON object".to_owned(),
            ));
        };
        let id = match fields.remove("id") {
            Some(id @ Value::String(_)) => id,
            Some(Value::Number(number)) if number.is_u64() => Value::Number(number),
            _ => {
                return Err(Rejected::new(
                    Value::Null,
                    "a request needs an \"id\" that is a string or a non-negative integer"
                        .to_owned(),
                ))
            }
        };
        let reject = |error: String| Rejected::new(id.clone(), error);
        let op = match fields.remove("op") {
            Some(Value::String(op)) => op,
            _ => return Err(reject("a request needs an \"op\" string".to_owned())),
        };
        let args = match fields.remove("args") {
            None => Vec::new(),
            Some(Value::Array(args)) => args
                .into_iter()
                .map(argument)
                .collect::<Result<_, _>>()
                .map_err(reject)?,
            Some(_) => return Err(reject("\"args\" must be an array".to_owned())),
        };
        if let Some(field) = fields.keys().next() {
            return Err(reject(format!("unknown request field {field:?}")));
        }
        let op = match op.as_str() {
            "ping" => Op::Ping,
            "version" => Op::Version,
            "shutdown" => Op::Shutdown,
            "ls" => Op::Command("ls"),
            "find" => Op::Command("find"),
            "cp" => Op::Command("cp"),
            "rm" => Op::Command("rm"),
            _ => {
                return Err(reject(format!(
                    "unknown op {op:?}; expected ping, version, ls, find, cp, rm or shutdown"
                )))
            }
        };
        if let (Op::Ping | Op::Version | Op::Shutdown, Some(_)) = (&op, args.first()) {
            return Err(reject(format!("{} takes no args", op.name())));
        }
        Ok(Self { id, op, args })
    }
}

/// One command-line argument: a string, or `{"encoding": "base64",
/// "value": ...}` for bytes that are not UTF-8, as in a file name.
fn argument(value: Value) -> Result<OsString, String> {
    const EXPECTED: &str =
        "each of \"args\" must be a string or {\"encoding\": \"base64\", \"value\": \"...\"}";
    match value {
        Value::String(text) => Ok(OsString::from(text)),
        Value::Object(fields) => {
            let (Some(Value::String(encoding)), Some(Value::String(value)), 2) =
                (fields.get("encoding"), fields.get("value"), fields.len())
            else {
                return Err(EXPECTED.to_owned());
            };
            if encoding != "base64" {
                return Err(EXPECTED.to_owned());
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(value)
                .map_err(|error| format!("an argument is not valid base64: {error}"))?;
            Ok(OsString::from_vec(bytes))
        }
        _ => Err(EXPECTED.to_owned()),
    }
}

#[cfg(test)]
#[path = "daemon/tests.rs"]
mod tests;
