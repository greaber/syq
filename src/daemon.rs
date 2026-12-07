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
//!
//! The daemon never blocks on a client: replies a client is not reading
//! wait in memory, and the daemon reads nothing more for that client, from
//! its requests or its command's output, until it reads them. So a signal
//! always reaches the daemon, and a client that stops reading holds up only
//! its own command.

use anyhow::{bail, ensure, Context, Result};
use base64::Engine as _;
use clap::{Arg, Command};
use serde::Serialize;
use serde_json::Value;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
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
/// How much of a command's output the daemon encodes as events before it
/// writes them to the client. Each event repeats the request's id, which
/// may be long, so this bounds the events rather than the output.
const EVENT_BATCH: usize = 64 << 10;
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
        stdout_error: None,
    };
    let stop = daemon.serve()?;
    // Gives stdout back as the daemon found it and removes the socket,
    // before a signal ends the process.
    daemon.connections.clear();
    drop(daemon.listener.take());
    if let Stop::Signal(signal) = stop {
        daemon.signals.end_by(signal);
        return Ok(128 + signal);
    }
    if let Some(error) = &daemon.stdout_error {
        // The daemon then exits with status 1, as a command does whose
        // output could not all be written.
        crate::output::command_stdout_failed(error);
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
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn pthread_is_threaded_np() -> libc::c_int;
        }
        // SAFETY: it only reports whether this process has ever started a
        // thread, which is stricter than whether one runs now.
        ensure!(
            unsafe { pthread_is_threaded_np() } == 0,
            "syq daemon started after starting a thread"
        );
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
    /// Set once the daemon is to stop; it then writes the replies its
    /// clients have not read yet, and takes no more requests.
    stop: Option<Stop>,
    /// Why writing replies to stdout failed, unless its reader closed it.
    stdout_error: Option<io::Error>,
}

impl Daemon<'_> {
    fn serve(&mut self) -> Result<Stop> {
        loop {
            if let Some(signal) = self.signals.termination() {
                return Ok(Stop::Signal(signal));
            }
            self.note_stdout_failure();
            if let Some(stop) = self.stop {
                if !self.connections.iter().any(Connection::blocked) {
                    return Ok(stop);
                }
            } else if let Some(index) = self.next_request() {
                self.answer(index);
                self.last_request = Instant::now();
                if self
                    .max_requests
                    .is_some_and(|limit| self.answered >= limit)
                {
                    self.stop.get_or_insert(Stop::Finished);
                }
                // Take requests that other clients sent meanwhile, so that
                // they get their turns before this client's next one.
                if self.listener.is_some() {
                    self.remove_finished();
                }
                self.wait(Some(Duration::ZERO))?;
                continue;
            }
            self.remove_finished();
            let timeout = match (self.stop, self.idle_timeout) {
                (Some(_), _) => None,
                (None, _) if self.listener.is_none() && self.connections.is_empty() => {
                    return Ok(Stop::Finished)
                }
                (None, Some(limit)) => match limit.checked_sub(self.last_request.elapsed()) {
                    Some(left) if !left.is_zero() => Some(left),
                    _ => {
                        self.stop = Some(Stop::Finished);
                        continue;
                    }
                },
                (None, None) => None,
            };
            self.wait(timeout)?;
        }
    }

    fn remove_finished(&mut self) {
        let cursor = self.next;
        let mut index = 0;
        self.connections.retain(|connection| {
            let finished = connection.finished();
            if finished && index < cursor {
                self.next -= 1;
            }
            index += 1;
            !finished
        });
    }

    /// Nobody reads a daemon whose stdout failed, so it stops. A failure
    /// other than a closed reader is kept for the daemon's exit status.
    fn note_stdout_failure(&mut self) {
        if self.listener.is_some() {
            return;
        }
        let Some(connection) = self.connections.first_mut() else {
            return;
        };
        if connection.output_failed {
            self.stop.get_or_insert(Stop::Finished);
            if let Some(error) = connection.error.take() {
                self.stdout_error = Some(error);
            }
        }
    }

    /// The connection whose request is answered next, taking clients in
    /// turn. A client that has not read its earlier replies waits.
    fn next_request(&mut self) -> Option<usize> {
        let count = self.connections.len();
        for offset in 0..count {
            let index = (self.next + offset) % count;
            let connection = &mut self.connections[index];
            if !connection.output_failed && !connection.blocked() && connection.has_request() {
                self.next = index + 1;
                return Some(index);
            }
        }
        None
    }

    /// Wait for a client, a client's input or readiness for its replies, or
    /// a signal, for at most `timeout`, then take what arrived.
    fn wait(&mut self, timeout: Option<Duration>) -> Result<()> {
        let mut descriptors = vec![readable(self.signals.wake.as_raw_fd())];
        let listening = self
            .listener
            .as_ref()
            .filter(|_| self.stop.is_none() && self.connections.len() < MAX_CONNECTIONS);
        if let Some(listener) = listening {
            descriptors.push(readable(listener.listener.as_raw_fd()));
        }
        let listening = listening.is_some();
        let first_connection = descriptors.len();
        let mut watched = Vec::new();
        for (index, connection) in self.connections.iter_mut().enumerate() {
            let descriptor = if connection.blocked() {
                writable(connection.output.as_raw_fd())
            } else if self.stop.is_none() && connection.wants_input() {
                readable(connection.input.as_raw_fd())
            } else {
                continue;
            };
            watched.push(index);
            descriptors.push(descriptor);
        }
        if !poll(&mut descriptors, timeout)? {
            return Ok(());
        }
        if descriptors[0].revents != 0 {
            self.signals.drain();
        }
        if listening && descriptors[1].revents != 0 {
            self.accept()?;
        }
        for (position, &index) in watched.iter().enumerate() {
            let descriptor = descriptors[first_connection + position];
            if descriptor.revents == 0 {
                continue;
            }
            let connection = &mut self.connections[index];
            if descriptor.events == libc::POLLOUT {
                connection.flush();
            } else {
                connection.fill();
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

    /// Answer the request that `next_request` found for connection `index`.
    fn answer(&mut self, index: usize) {
        self.answered += 1;
        let line = self.connections[index]
            .ready
            .take()
            .expect("the connection has a request");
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
        let mut exited = None;
        let status = loop {
            let stopping = self.signals.termination();
            if let (Some(signal), false, None) = (stopping, forwarded, exited) {
                // The command ends as it would for this signal; the daemon
                // then stops after answering.
                // SAFETY: kill only sends a signal to the unreaped child.
                unsafe { libc::kill(child.pid, signal) };
                forwarded = true;
            }
            if exited.is_none() && self.signals.take_child_exit() {
                exited = child.try_wait();
                if exited.is_some() {
                    child.limit_to_queued();
                }
            }
            child.forward(id, connection);
            if stopping.is_some() && connection.blocked() {
                // A stopping daemon waits for no client: one that is not
                // reading gets no more replies.
                connection.abandon();
                child.forward(id, connection);
            }
            let waiting_for_client = connection.blocked();
            if !waiting_for_client {
                if let Some(status) = exited {
                    if child.finished() {
                        break status;
                    }
                    // What the command left queued is there to read.
                    child.read_queued();
                    continue;
                }
            }
            let mut descriptors = vec![readable(self.signals.wake.as_raw_fd())];
            let mut streams = Vec::new();
            if waiting_for_client {
                descriptors.push(writable(connection.output.as_raw_fd()));
            } else {
                for (n, stream) in child.streams.iter().enumerate() {
                    if let Some(pipe) = &stream.pipe {
                        streams.push(n);
                        descriptors.push(readable(pipe.as_raw_fd()));
                    }
                }
            }
            if let Err(error) = poll(&mut descriptors, None) {
                if exited.is_none() {
                    // Without poll the command's output cannot be taken;
                    // end it rather than leave it blocked on a full pipe.
                    // SAFETY: as above.
                    unsafe { libc::kill(child.pid, libc::SIGKILL) };
                    let _ = child.wait();
                }
                return Outcome::failed(id, 1, format!("wait for syq {name}: {error:#}"));
            }
            if descriptors[0].revents != 0 {
                self.signals.drain();
            }
            if waiting_for_client {
                if descriptors[1].revents != 0 {
                    connection.flush();
                }
                continue;
            }
            for (position, &n) in streams.iter().enumerate() {
                if descriptors[position + 1].revents != 0 {
                    child.streams[n].read_once();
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
        // Before the fork, so that nothing can fail once a child runs.
        for pipe in [&stdout, &stderr] {
            set_nonblocking(pipe.as_raw_fd())?;
        }
        let blocked = self.signals.block()?;
        // SAFETY: this process has one thread (`require_single_thread`), so
        // no lock is held across the fork. The child resets what it inherits
        // and runs the command without returning here.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            self.signals.restore_in_child();
            self.enter_child(argv, &stdout_write, &stderr_write);
        }
        let forked = io::Error::last_os_error();
        self.signals.unblock(&blocked);
        if pid < 0 {
            return Err(forked);
        }
        Ok(Running {
            pid,
            streams: [Stream::new("stdout", stdout), Stream::new("stderr", stderr)],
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

fn writable(fd: RawFd) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLOUT,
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

/// Make `fd` non-blocking, and return the status flags it had.
fn set_nonblocking(fd: RawFd) -> io::Result<libc::c_int> {
    // SAFETY: fcntl only reads and changes a descriptor's status flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(flags)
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
    // A listing that fails part way could leave a descriptor open.
    let mut open = Vec::new();
    for entry in fs::read_dir(listing)? {
        let name = entry?.file_name();
        if let Some(fd) = name.to_str().and_then(|name| name.parse::<RawFd>().ok()) {
            if fd >= first {
                open.push(fd);
            }
        }
    }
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
    /// Non-blocking, so that a client that is not reading cannot stop the
    /// daemon.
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
    /// The next request, taken from `buffer` but not yet answered. Input is
    /// read only while there is none, so a client sending faster than the
    /// daemon answers waits rather than filling the daemon's memory.
    ready: Option<Line>,
    /// Replies the client has not read yet.
    pending: Vec<u8>,
    output_failed: bool,
    /// Why writing failed, unless the client had closed its end.
    error: Option<io::Error>,
    /// The status flags `output` had before it was made non-blocking, put
    /// back when the daemon is done with it: the daemon's stdout may be
    /// shared with other processes, such as a shell on the same terminal.
    restore_flags: Option<libc::c_int>,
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
        let flags = set_nonblocking(output.as_raw_fd()).context("set up stdout")?;
        let mut connection = Self::new(File::from(input), File::from(output));
        connection.restore_flags = Some(flags);
        Ok(connection)
    }

    fn socket(stream: UnixStream) -> Result<Self> {
        // Input is read only when poll reports it, but a socket's input and
        // output share this mode.
        stream
            .set_nonblocking(true)
            .context("set up a client's socket")?;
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
            ready: None,
            pending: Vec::new(),
            output_failed: false,
            error: None,
            restore_flags: None,
        }
    }

    /// Whether this client has nothing more to send or to receive.
    fn finished(&self) -> bool {
        self.output_failed
            || (self.input_ended
                && self.buffer.is_empty()
                && self.ready.is_none()
                && self.pending.is_empty())
    }

    /// Whether replies wait for the client to read them.
    fn blocked(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Whether a request is ready to answer, taking the next one from the
    /// input read so far. Blank lines are skipped.
    fn has_request(&mut self) -> bool {
        while self.ready.is_none() {
            match self.take_line() {
                Some(Line::Request(bytes)) if bytes.iter().all(u8::is_ascii_whitespace) => {}
                line @ Some(_) => self.ready = line,
                None => break,
            }
        }
        self.ready.is_some()
    }

    /// Whether to read more input: only once every request read so far is
    /// answered and its replies are read.
    fn wants_input(&mut self) -> bool {
        !self.input_ended && !self.output_failed && !self.blocked() && !self.has_request()
    }

    /// Take one read of input. Called after poll reports it ready.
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
            Err(error) => {
                self.buffer.truncate(start);
                self.input_ended = error.kind() != io::ErrorKind::WouldBlock;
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

    fn send_line(&mut self, reply: &impl Serialize) {
        if self.output_failed {
            return;
        }
        serde_json::to_writer(&mut self.pending, reply).expect("replies serialize");
        self.pending.push(b'\n');
        self.flush();
    }

    /// Write as much of the pending replies as the client takes without
    /// waiting. After a failure, as when the client has gone, further
    /// replies to it are dropped.
    fn flush(&mut self) {
        let mut written = 0;
        while written < self.pending.len() {
            match self.output.write(&self.pending[written..]) {
                Ok(0) => {
                    self.fail(io::ErrorKind::WriteZero.into());
                    return;
                }
                Ok(count) => written += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    self.fail(error);
                    return;
                }
            }
        }
        self.pending.drain(..written);
    }

    fn fail(&mut self, error: io::Error) {
        if error.kind() != io::ErrorKind::BrokenPipe {
            self.error = Some(error);
        }
        self.abandon();
    }

    /// Drop the replies the client has not read, and any later ones.
    fn abandon(&mut self) {
        self.output_failed = true;
        self.pending = Vec::new();
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(flags) = self.restore_flags {
            // SAFETY: fcntl only sets the status flags of a descriptor this
            // connection owns.
            unsafe { libc::fcntl(self.output.as_raw_fd(), libc::F_SETFL, flags) };
        }
    }
}

/// A Unix socket the daemon created and listens on, removed when dropped
/// unless something else has replaced it.
struct Listener {
    listener: UnixListener,
    path: PathBuf,
    /// The directory that was checked, held open so that the socket is
    /// created, checked and removed there even if the directory's path
    /// comes to name another.
    directory: File,
    name: CString,
    identity: (u64, u64),
}

impl Listener {
    /// Listen on a new socket at `path`, never replacing anything there.
    /// The socket's directory must be accessible only to this user, so no
    /// one else can reach the socket.
    fn bind(path: &Path) -> Result<Self> {
        ensure!(
            !path.as_os_str().as_bytes().ends_with(b"/"),
            "{} does not name a file for the socket",
            path.display()
        );
        let (directory_path, name) = match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) if parent.as_os_str().is_empty() => (Path::new("."), name),
            (Some(parent), Some(name)) => (parent, name),
            _ => bail!("{} does not name a file for the socket", path.display()),
        };
        // Clients connect by the path, which a socket address limits.
        let longest = crate::private_broker::max_socket_path();
        ensure!(
            path.as_os_str().len() <= longest,
            "the socket path {} is longer than this system allows ({longest} bytes)",
            path.display()
        );
        let directory = match crate::state_file::open_private_dir(
            directory_path,
            "the socket's directory",
            false,
            crate::state_file::DirRule::NoGroupOther,
        ) {
            Ok(Some(directory)) => directory,
            Ok(None) => bail!(
                "the socket's directory {} does not exist",
                directory_path.display()
            ),
            Err(error) => {
                return Err(error.context(
                    "the socket needs a directory that only you can access, such as \
                     $XDG_RUNTIME_DIR, or $TMPDIR on macOS",
                ))
            }
        };
        let name = CString::new(name.as_bytes()).context("the socket path contains a NUL byte")?;
        let listener = match bind_in(&directory, &name) {
            Ok(listener) => listener,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => bail!(
                "{} already exists; remove it if no syq daemon is using it",
                path.display()
            ),
            Err(error) => {
                return Err(error).with_context(|| format!("listen on {}", path.display()))
            }
        };
        Self::from_bound(listener, path, directory, name)
    }

    fn from_bound(
        listener: UnixListener,
        path: &Path,
        directory: File,
        name: CString,
    ) -> Result<Self> {
        let created = stat_at(&directory, &name)
            .with_context(|| format!("inspect the new socket {}", path.display()))?;
        let mode = crate::sys::stat_mode(&created);
        // SAFETY: geteuid has no preconditions.
        let user = unsafe { libc::geteuid() };
        ensure!(
            mode & crate::sys::MODE_TYPE_MASK == crate::sys::MODE_SOCKET
                && created.st_uid == user
                && mode & 0o7777 == 0o600,
            "the new socket {} must be a socket owned by you with mode 0600 (mode {:o})",
            path.display(),
            mode & 0o7777
        );
        let listener = Self {
            listener,
            path: path.to_path_buf(),
            directory,
            name,
            identity: (crate::sys::stat_dev(&created), created.st_ino),
        };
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
                    Ok(peer) if peer == user => return Ok(Some(stream)),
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
        let ours = stat_at(&self.directory, &self.name)
            .is_ok_and(|stat| (crate::sys::stat_dev(&stat), stat.st_ino) == self.identity);
        if ours {
            let _ = unlink_at(&self.directory, &self.name);
        }
    }
}

/// Bind a new socket `name` in `directory`. Binding takes a path, so the
/// daemon works in the directory for that moment. The socket gets mode 600
/// from the creation mask, not from a change by path afterwards.
fn bind_in(directory: &File, name: &CStr) -> io::Result<UnixListener> {
    // Only to come back to: Linux needs no permission to open it so.
    #[cfg(target_os = "linux")]
    const WORKING: libc::c_int = libc::O_PATH;
    #[cfg(not(target_os = "linux"))]
    const WORKING: libc::c_int = libc::O_RDONLY;
    let working = crate::sys::open_at(
        libc::AT_FDCWD,
        c".",
        WORKING | libc::O_DIRECTORY | libc::O_CLOEXEC,
        0,
    )?;
    // SAFETY: fchdir only changes this process's working directory, which
    // nothing else uses meanwhile in a single thread.
    crate::sys::retry_zero(|| unsafe { libc::fchdir(directory.as_raw_fd()) })?;
    // SAFETY: umask only swaps the creation mask; as above.
    let previous = unsafe { libc::umask(0o177) };
    let bound = UnixListener::bind(OsStr::from_bytes(name.to_bytes()));
    unsafe { libc::umask(previous) };
    // SAFETY: as above.
    crate::sys::retry_zero(|| unsafe { libc::fchdir(working.as_raw_fd()) })?;
    bound
}

fn stat_at(directory: &File, name: &CStr) -> io::Result<libc::stat> {
    // SAFETY: an all-zero stat is a valid value for fstatat to fill.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: name is NUL-terminated and stat is live.
    crate::sys::retry_zero(|| unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    Ok(stat)
}

fn unlink_at(directory: &File, name: &CStr) -> io::Result<()> {
    // SAFETY: name is NUL-terminated; unlinkat removes only that entry.
    crate::sys::retry_zero(|| unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) })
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

/// The daemon's signal handlers, with the dispositions they replaced and
/// the signal mask it started with, so that each command starts with the
/// ones the daemon inherited.
struct Signals {
    wake: OwnedFd,
    _wake_write: OwnedFd,
    previous: Vec<(libc::c_int, libc::sigaction)>,
    inherited_mask: libc::sigset_t,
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
        // The daemon learns from SIGCHLD that a command ended, so it must
        // not stay blocked, as a supervisor may start the daemon with it.
        // SAFETY: both sets are initialized before use.
        let inherited_mask = unsafe {
            let mut child: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut child);
            libc::sigaddset(&mut child, libc::SIGCHLD);
            let mut inherited: libc::sigset_t = std::mem::zeroed();
            let result = libc::pthread_sigmask(libc::SIG_UNBLOCK, &child, &mut inherited);
            if result != 0 {
                return Err(io::Error::from_raw_os_error(result)).context("unblock SIGCHLD");
            }
            inherited
        };
        Ok(Self {
            wake,
            _wake_write: wake_write,
            previous,
            inherited_mask,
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
        // SAFETY: old is a mask `block` or `install` saved.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, old, std::ptr::null_mut()) };
    }

    /// In a forked child: give back the actions the daemon replaced, then
    /// the signal mask the daemon started with.
    fn restore_in_child(&self) {
        WAKE.store(-1, Ordering::SeqCst);
        for (signal, action) in &self.previous {
            // SAFETY: action is the one sigaction reported for this signal.
            unsafe { libc::sigaction(*signal, action, std::ptr::null_mut()) };
        }
        self.unblock(&self.inherited_mask);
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
    /// The pipe, until the stream ends or, once the command has exited,
    /// until what it left queued is read. A process it started may still
    /// write there; that output is not part of the request.
    pipe: Option<File>,
    /// Output read but not yet passed on.
    partial: Vec<u8>,
    /// Once the command has exited: how much of its queued output is left.
    queued: Option<usize>,
}

impl Stream {
    fn new(name: &'static str, pipe: OwnedFd) -> Self {
        Self {
            name,
            pipe: Some(File::from(pipe)),
            partial: Vec::new(),
            queued: None,
        }
    }

    /// Take one read of the pipe into `partial`. The stream ends at the
    /// pipe's end, on an error, or once the queued output is read.
    fn read_once(&mut self) {
        let Some(pipe) = &mut self.pipe else {
            return;
        };
        let want = self.queued.map_or(READ_CHUNK, |left| left.min(READ_CHUNK));
        let start = self.partial.len();
        self.partial.resize(start + want, 0);
        let read = loop {
            match pipe.read(&mut self.partial[start..]) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                other => break other,
            }
        };
        let count = match read {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && self.queued.is_none() => {
                self.partial.truncate(start);
                return;
            }
            Err(_) => 0,
        };
        self.partial.truncate(start + count);
        if let Some(left) = &mut self.queued {
            *left -= count;
        }
        if count == 0 || self.queued == Some(0) {
            self.pipe = None;
        }
    }

    /// Once the command has exited: read only what is already queued.
    fn limit_to_queued(&mut self) {
        if let Some(pipe) = &self.pipe {
            let mut count: libc::c_int = 0;
            // SAFETY: FIONREAD stores the pipe's queued byte count in an int.
            // It does not fail on a pipe this process holds open.
            let result = unsafe { libc::ioctl(pipe.as_raw_fd(), libc::FIONREAD, &mut count) };
            self.queued = Some(if result < 0 {
                0
            } else {
                usize::try_from(count).unwrap_or(0)
            });
        }
    }

    /// Append an event to `events` for each complete line, and for what is
    /// left once `end` says no more output follows, until `events` holds
    /// `limit` bytes. A line longer than `MAX_EVENT` goes in pieces. True
    /// when it stopped at the limit with output left.
    fn take_events(&mut self, id: &Value, end: bool, events: &mut Vec<u8>, limit: usize) -> bool {
        let mut start = 0;
        let mut full = false;
        while start < self.partial.len() {
            if events.len() >= limit {
                full = true;
                break;
            }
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
        full
    }
}

/// A forked command and its output pipes.
struct Running {
    pid: libc::pid_t,
    /// stdout and stderr.
    streams: [Stream; 2],
}

impl Running {
    /// Pass the output read so far to the client as events, as far as it
    /// takes them without waiting. Output nobody can receive is dropped.
    fn forward(&mut self, id: &Value, connection: &mut Connection) {
        for stream in &mut self.streams {
            loop {
                if connection.output_failed {
                    stream.partial.clear();
                    break;
                }
                let end = stream.pipe.is_none();
                let more = stream.take_events(id, end, &mut connection.pending, EVENT_BATCH);
                connection.flush();
                if !more || connection.blocked() {
                    break;
                }
            }
            if connection.blocked() {
                return;
            }
        }
    }

    fn limit_to_queued(&mut self) {
        for stream in &mut self.streams {
            stream.limit_to_queued();
        }
    }

    fn read_queued(&mut self) {
        for stream in &mut self.streams {
            stream.read_once();
        }
    }

    /// Whether all output that belongs to the request is passed on.
    fn finished(&self) -> bool {
        self.streams
            .iter()
            .all(|stream| stream.pipe.is_none() && stream.partial.is_empty())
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

/// One command-line argument: a string, or `{"encoding": "utf-8" or
/// "base64", "value": ...}`, the form syq's JSON output gives paths, with
/// base64 for bytes that are not UTF-8, as in a file name.
fn argument(value: Value) -> Result<OsString, String> {
    const EXPECTED: &str = "each of \"args\" must be a string or \
         {\"encoding\": \"utf-8\" or \"base64\", \"value\": \"...\"}";
    let bytes = match value {
        Value::String(text) => text.into_bytes(),
        Value::Object(mut fields) => {
            let encoding = fields.remove("encoding");
            let value = fields.remove("value");
            let (Some(Value::String(encoding)), Some(Value::String(value)), true) =
                (encoding, value, fields.is_empty())
            else {
                return Err(EXPECTED.to_owned());
            };
            match encoding.as_str() {
                "utf-8" => value.into_bytes(),
                "base64" => base64::engine::general_purpose::STANDARD
                    .decode(value)
                    .map_err(|error| format!("an argument is not valid base64: {error}"))?,
                _ => return Err(EXPECTED.to_owned()),
            }
        }
        _ => return Err(EXPECTED.to_owned()),
    };
    // No command-line argument can hold one.
    if bytes.contains(&0) {
        return Err("an argument contains a NUL byte".to_owned());
    }
    Ok(OsString::from_vec(bytes))
}

#[cfg(test)]
#[path = "daemon/tests.rs"]
mod tests;
