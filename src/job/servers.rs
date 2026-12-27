//! How to reach the other side ([`serve`]) on servers, and which of them to ask.

use super::run::{guarded, is_id};
use super::serve::{FAILED, GUARDED, HERE};
use super::*;
use crate::conn::{RemoteSpec, SshMultiplexer};
use anyhow::bail;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{BufRead as _, Read as _};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Instant;

/// The exit status of an `ssh` that has no connection, or lost it.
pub(super) const NO_CONNECTION: i32 = 255;
/// How often to try again to reach a server that did answer before.
pub(super) const AGAIN: Duration = Duration::from_secs(3);
/// Whoever starts a job waits this long for a lost connection.
const STARTS_WITHIN: Duration = Duration::from_secs(120);

/// How to reach syq on servers, as for a copy.
#[derive(Clone, Debug, clap::Args)]
#[group(skip)]
pub(super) struct Options {
    /// Remote-shell command, e.g. "ssh -p 2222"
    #[arg(short = 'e', long, global = true, value_name = "COMMAND")]
    rsh: Option<String>,
    /// Run this syq on the servers instead of the one that syq installs
    #[arg(long, global = true, value_name = "PATH")]
    syq_path: Option<String>,
    /// Run the `syq` on the servers' PATH, and install nothing
    #[arg(long, global = true, conflicts_with = "syq_path")]
    no_bootstrap: bool,
}

/// The command for a server that has its side do this.
fn there<'a>(spec: &RemoteSpec, args: impl IntoIterator<Item = &'a OsStr>) -> String {
    let words = args.into_iter().map(guarded);
    let words: Vec<_> = std::iter::once(GUARDED.to_owned()).chain(words).collect();
    spec.program_command(&words)
}

impl Options {
    /// Whether a plain `syq job` gets to the same servers, and installs nothing where that is
    /// not wanted.
    pub(super) fn are_plain(&self) -> bool {
        self.rsh.is_none() && self.may_install()
    }

    fn may_install(&self) -> bool {
        self.syq_path.is_none() && !self.no_bootstrap
    }

    fn spec(&self, server: &str, silent: bool) -> Result<RemoteSpec> {
        let endpoint = crate::cli::parse_native_endpoint(Some(server))?;
        let endpoint = endpoint.context("no server")?;
        ensure!(
            !endpoint.host.starts_with('@'),
            "jobs are on servers, and {server} is a receiving machine"
        );
        let mut rsh = crate::cli::parse_rsh(&self.rsh)?;
        crate::transfer::ensure_port_reaches_ssh(endpoint.port, &rsh)?;
        let mut open = None;
        if self.rsh.is_none() {
            let (user, host) = (endpoint.user.as_deref(), &endpoint.host);
            open = crate::persistence::open_connection(user, host, endpoint.port).unwrap_or_else(
                |error| {
                    crate::output::diagnostic!("syq job: warning: cannot use persistent SSH connections ({error:#}); continuing without persistence");
                    None
                },
            );
            // Whoever only asks for a job need not wait for minutes, or notice much later
            // that the network is gone.
            for option in [
                "ForwardAgent=no",
                "RemoteCommand=none",
                "ClearAllForwardings=yes",
                "ConnectTimeout=10",
                "ServerAliveInterval=5",
                "ServerAliveCountMax=3",
            ] {
                rsh.extend(["-o".into(), option.into()]);
            }
            rsh.extend(["-T".into(), "-x".into()]);
            if silent {
                rsh.extend(["-o".into(), "BatchMode=yes".into()]);
            }
        }
        Ok(RemoteSpec {
            syq_path: self.syq_path.clone(),
            bootstrap_helper: self.may_install(),
            quiet: silent,
            ssh_multiplexer: open.map(|control| Arc::new(SshMultiplexer::open(&control))),
            ..RemoteSpec::new(endpoint.user, endpoint.host, endpoint.port, rsh)
        })
    }

    /// `run` gets a command and returns its exit status, and what else it wants. If syq is not
    /// there yet, it gets another one once it is.
    pub(super) fn ask<T>(
        &self,
        (server, silent): (&str, bool),
        args: &[OsString],
        has_answered: impl Fn(&T) -> bool,
        mut run: impl FnMut(Command) -> Result<(Option<i32>, T)>,
    ) -> Result<(Option<i32>, T)> {
        let spec = self.spec(server, silent)?;
        let command = there(&spec, args.iter().map(|arg| &**arg));
        let login = || {
            let open = spec.on_open_connection(&command);
            let plain = || crate::remote_to_remote::plain_command(&spec, &command);
            let mut login = open.unwrap_or_else(plain);
            login.stdin(Stdio::null());
            login
        };
        let (code, answer) = run(login())?;
        let is_missing = crate::remote_helper::needs_install(code) && !has_answered(&answer);
        if !is_missing || !self.may_install() {
            return Ok((code, answer));
        }
        spec.install_helper()?;
        run(login())
    }
}

/// Does not go on without this process, which may have no use for it any more.
struct Stopped(Child);

impl Drop for Stopped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// What came of asking a server, besides the answer itself.
#[derive(Default)]
pub(super) struct Answer {
    /// There was one, even if it did not come to its end.
    pub(super) came: bool,
    /// The lines of its errors, if the user has not seen them.
    pub(super) errors: Vec<String>,
}

impl Answer {
    /// Run `command` and give its answer to `take`. Also returns its exit status. If this
    /// `prints` what comes, it fails once nobody reads that.
    pub(super) fn read(
        mut command: Command,
        keeps_errors: bool,
        prints: bool,
        take: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<(Option<i32>, Self)> {
        let errors = match keeps_errors {
            true => Stdio::piped(),
            false => Stdio::inherit(),
        };
        let mut child = Stopped(command.stdout(Stdio::piped()).stderr(errors).spawn()?);
        let (send, said) = std::sync::mpsc::channel();
        let errors = child.0.stderr.take();
        // Nothing waits until somebody has read them.
        std::thread::spawn(move || {
            let lines = errors.map(|errors| io::BufReader::new(errors).split(b'\n'));
            for line in lines.into_iter().flatten().map_while(Result::ok) {
                let line = String::from_utf8_lossy(&line).trim().to_owned();
                if !line.is_empty() && send.send(line).is_err() {
                    break;
                }
            }
        });
        let mut output = child.0.stdout.take().context("no output")?;
        let (mut some, mut before) = (vec![0; 1 << 16], Some(Vec::new()));
        loop {
            wait_for_more(&output, prints)?;
            let read = output.read(&mut some)?;
            if read == 0 {
                break;
            }
            let Some(greeting) = &mut before else {
                take(&some[..read])?;
                continue;
            };
            greeting.extend_from_slice(&some[..read]);
            if let Some((answer, is_as_it_was)) = answer_in(greeting) {
                // A log that goes on after a new login begins where that many bytes were read.
                ensure!(
                    is_as_it_was,
                    "a terminal on the way changes what the server says. Reach it without one, as ssh -T does"
                );
                take(answer)?;
                before = None;
            }
        }
        let code = child.0.wait()?.code();
        // A connection that ssh leaves for others can keep them open for hours.
        let errors = || said.recv_timeout(Duration::from_millis(200)).ok();
        let answer = Self {
            came: before.is_none(),
            errors: std::iter::from_fn(errors).collect(),
        };
        Ok((code, answer))
    }

    /// Fails if that is not what the server itself has said.
    pub(super) fn check(&self, server: &str, code: Option<i32>) -> Result<()> {
        match code {
            Some(NO_CONNECTION) => bail!("no connection to {server}"),
            Some(0) if !self.came => bail!("{server} does not answer"),
            _ => Ok(()),
        }
    }
}

/// Returns once there is something to read from `output`. If this `prints` that, it fails
/// once nobody reads it. A command that says nothing for hours would not tell.
fn wait_for_more(output: &impl AsRawFd, prints: bool) -> Result<()> {
    let poll = |fd, events| libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    // One below 0 stands for nothing.
    let own = if prints { libc::STDOUT_FILENO } else { -1 };
    let mut both = [poll(output.as_raw_fd(), libc::POLLIN), poll(own, 0)];
    loop {
        // SAFETY: there are two of these, and they live throughout the call.
        let ready = unsafe { libc::poll(both.as_mut_ptr(), 2, -1) };
        if ready > 0 && both[0].revents == 0 {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe).into());
        }
        if ready > 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error.into());
        }
    }
}

/// What comes after the line [`HERE`], and whether it comes as it is. Before that can be what a
/// login shell says. A terminal on the way changes how lines end.
pub(super) fn answer_in(output: &[u8]) -> Option<(&[u8], bool)> {
    let mut places = output.windows(HERE.len());
    let at = places.position(|place| place == HERE.as_bytes())?;
    let rest = &output[at + HERE.len()..];
    let end = rest.iter().position(|byte| *byte == b'\n')?;
    Some((&rest[end + 1..], end == 0))
}

/// What a server says that was asked to start a job.
pub(crate) struct Started {
    /// The exit status. None if ssh was killed.
    pub(crate) code: Option<i32>,
    /// Then the job can have begun even if there is no ID.
    was_reached: bool,
    /// The answer to [`begun_command`] says so.
    has_failed: bool,
    pub(crate) id: Option<String>,
}

impl Started {
    pub(crate) fn new((code, output): (Option<i32>, Vec<u8>)) -> Self {
        // Of this, a terminal changes nothing that matters. And the job may have begun.
        let answer = answer_in(&output).map(|(answer, _)| String::from_utf8_lossy(answer));
        // Something on the way can say more after that.
        let first = answer.iter().flat_map(|answer| answer.lines()).next();
        let first = first.unwrap_or_default().trim();
        let has_failed = first == FAILED;
        let id = (code == Some(0) && is_id(first)).then(|| first.to_owned());
        // The server never ends like that without an ID, so something is lost.
        let is_odd = code == Some(0) && answer.is_some() && id.is_none() && !has_failed;
        Self {
            code: code.filter(|_| !is_odd),
            was_reached: answer.is_some(),
            has_failed,
            id,
        }
    }

    /// Whether nobody can tell if there is a job now.
    pub(crate) fn is_unclear(&self) -> bool {
        self.id.is_none() && self.has_no_end() && self.was_reached
    }

    /// The connection was lost, or never there, which looks the same in the first moment.
    pub(crate) fn has_no_end(&self) -> bool {
        matches!(self.code, None | Some(NO_CONNECTION))
    }
}

/// Have `server` start a job. `ask` returns the exit status, and what came. If the connection
/// was lost, it is told to ask what became of that instead ([`begun_command`]), so nothing is
/// ever started twice. The server `is_remembered` before that, so that the job can be found
/// in any case. Messages begin with `program`.
pub(crate) fn start(
    program: &str,
    server: &str,
    is_remembered: bool,
    mut ask: impl FnMut(bool) -> Result<(Option<i32>, Vec<u8>)>,
) -> Result<Started> {
    let is_new = is_remembered && !Remembered::read().servers.contains_key(server);
    if let Some(Err(error)) = is_remembered.then(|| remember(server, false)) {
        // As with a home directory that is read-only. The user still gets the name of the job.
        let _ = writeln!(
            io::stderr(),
            "{program}: cannot remember {server}, so name it to list its jobs: {error:#}"
        );
    }
    let remembered = is_new.then(Remembered::read);
    let (since, mut was_reached) = (Instant::now(), false);
    let mut start = || loop {
        let is_news = !was_reached;
        let mut started = Started::new(match ask(was_reached) {
            Err(_) if was_reached => (None, Vec::new()),
            answer => answer?,
        });
        if was_reached && started.id.is_none() && !started.has_failed {
            // Whatever went wrong now says nothing about the job.
            started.code = None;
        }
        started.was_reached |= was_reached;
        was_reached = started.was_reached;
        if !started.is_unclear() || since.elapsed() > STARTS_WITHIN {
            return Ok(started);
        }
        if is_news {
            let _ = writeln!(
                io::stderr(),
                "{program}: lost the connection to {server}; asking again"
            );
        }
        std::thread::sleep(AGAIN);
    };
    let started: Result<Started> = start();
    let can_have_begun =
        (started.as_ref()).is_ok_and(|started| started.id.is_some() || started.has_no_end());
    if is_remembered && can_have_begun {
        // Whoever looked meanwhile may have found no job there yet, and forgotten the server.
        // If this fails, that did not happen, most likely, and the user needs the name of the
        // job.
        let _ = remember(server, was_reached);
    } else if let Some(remembered) = remembered {
        // There is no job, and the name may not even be one of a server.
        remembered.forget(&[server]);
    }
    started
}

/// Has the server say what became of this start, as [`copy_command`] would.
pub(crate) fn begun_command(spec: &RemoteSpec, start: &str) -> String {
    there(spec, ["begun", start].map(OsStr::new))
}

/// A copy connects to the other server until then, and reads what authorizes that.
const READY_WITHIN: &str = "30";

/// The command for a server that starts the copy `command` as a job called `name`. It gives
/// `command` its own input if that `reads_input`. What it prints is for [`Started::new`].
pub(crate) fn copy_command(
    spec: &RemoteSpec,
    start: &str,
    name: &str,
    reads_input: bool,
    command: &str,
) -> String {
    let mut words = vec!["run", "--ready", READY_WITHIN, "--start", start];
    words.extend(["--name", name]);
    words.extend(reads_input.then_some("--input"));
    words.extend(["--", "sh", "-c", command]);
    there(spec, words.into_iter().map(OsStr::new))
}

/// The servers to ask, and whether each has ever answered.
pub(super) struct Remembered {
    pub(super) servers: BTreeMap<String, bool>,
    /// What the file was then. Another one takes its place with every change.
    file: Option<(u64, i64, i64)>,
}

impl Remembered {
    pub(super) fn read() -> Self {
        use std::os::unix::fs::MetadataExt as _;
        let read = || {
            let mut file = File::open(root()?.join("servers"))?;
            let is = file.metadata()?;
            let mut text = String::new();
            file.read_to_string(&mut text)?;
            anyhow::Ok((text, (is.ino(), is.mtime(), is.mtime_nsec())))
        };
        let (text, file) = read().map_or_else(|_| (String::new(), None), |(a, b)| (a, Some(b)));
        let server = |line: &str| match line.strip_prefix('?') {
            Some(server) => (server.to_owned(), false),
            None => (line.to_owned(), true),
        };
        let servers = text.lines().filter(|line| !line.is_empty());
        Self {
            servers: servers.map(server).collect(),
            file,
        }
    }

    /// Nothing changes if somebody has started a job since this was read, as that can be on
    /// one of these. That this fails does no harm.
    pub(super) fn forget(&self, servers: &[&str]) {
        let _ = change(|now| {
            if now.file == self.file {
                now.servers
                    .retain(|server, _| !servers.contains(&&**server));
            }
        });
    }
}

/// This makes a new file every time, so that nobody forgets the server who looked before.
pub(super) fn remember(server: &str, has_answered: bool) -> Result<()> {
    change(|now| {
        let known = now.servers.entry(server.to_owned()).or_default();
        *known |= has_answered;
        now.file = None;
    })
}

/// Several can do that at once, and nobody ever sees half of the list.
fn change(with: impl FnOnce(&mut Remembered)) -> Result<()> {
    let root = make_root()?;
    let mut options = OpenOptions::new();
    let options = options.write(true).create(true).truncate(false).mode(0o600);
    let lock = options.open(root.join("servers.lock"))?;
    // SAFETY: the descriptor is open.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut now = Remembered::read();
    let before = (now.servers.clone(), now.file);
    with(&mut now);
    if (&now.servers, now.file) == (&before.0, before.1) {
        return Ok(());
    }
    let line = |(server, has_answered): (&String, &bool)| match has_answered {
        true => format!("{server}\n"),
        false => format!("?{server}\n"),
    };
    let text: String = now.servers.iter().map(line).collect();
    replace_with(&root.join("servers"), text.as_bytes(), true)
}

/// Something on the way can hide the exit status, or say something of its own.
#[cfg(test)]
#[test]
fn only_the_id_of_a_job_says_that_one_has_begun() {
    for (says, id, is_unclear) in [
        ("k7wdq\r\nbye", Some("k7wdq"), false),
        (FAILED, None, false),
        ("", None, true),
        ("bye", None, true),
    ] {
        let output = format!("hello\n{HERE}\r\n{says}\n");
        let started = Started::new((Some(0), output.into_bytes()));
        assert_eq!(started.id.as_deref(), id, "{says}");
        assert_eq!(started.is_unclear(), is_unclear, "{says}");
    }
}
