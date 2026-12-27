//! What people type, on any machine. It asks the machines that have the jobs ([`serve`]).

use super::*;
use anyhow::{anyhow, bail};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};

/// The exit status of a server that does not have the program yet.
pub(crate) const MISSING: i32 = 125;
/// The same, if there are no jobs either, so that only `run` needs the program there.
pub(crate) const NEVER: i32 = 124;
/// That of an `ssh` that has no connection, or lost it.
pub(crate) const NO_CONNECTION: i32 = 255;
/// This machine, which needs no login.
pub(crate) const LOCAL: &str = "localhost";
/// How often to try again to reach a server that did answer before.
const AGAIN: Duration = Duration::from_secs(3);

/// How to reach the program on servers.
pub(crate) trait Servers: Sync {
    /// Runs the program there with `args`. It must not ask the user anything if `silent`.
    fn command(&self, server: &str, args: &[OsString], silent: bool) -> Result<Command>;
    /// Put the program there. This prints nothing where answers go.
    fn install(&self, server: &str, silent: bool) -> Result<()>;
}

#[derive(Debug, clap::Subcommand)]
pub(crate) enum What {
    /// List jobs, those that began last first
    List(List),
    /// Show what a job has printed
    Log {
        /// Go on until the job ends. That you stop watching does not stop it
        #[arg(short, long)]
        follow: bool,
        #[command(flatten)]
        job: Which,
    },
    /// Wait until a job ends, and exit with the status of its command
    Wait {
        #[command(flatten)]
        job: Which,
    },
    /// Stop a job, with all that it has started. What does not end by itself within 10
    /// seconds is killed
    Cancel {
        #[command(flatten)]
        job: Which,
    },
    /// Forget a job that has ended, with its log. This happens by itself after 14 days
    Remove {
        #[command(flatten)]
        job: Which,
    },
}

#[derive(Debug, Default, clap::Args)]
pub(crate) struct List {
    /// Print one JSON object per job
    #[arg(long)]
    pub(crate) json: bool,
    /// Ask only these servers, rather than all where jobs were started from here
    #[arg(value_name = "SERVER")]
    pub(crate) servers: Vec<String>,
}

#[derive(Debug, clap::Args)]
pub(crate) struct Which {
    /// The job, as the list shows it
    #[arg(value_name = "SERVER:JOB")]
    pub(crate) job: String,
}

/// What this program needs to know about itself.
pub(crate) struct Front<'a> {
    /// How to run this program's own [`serve::main`], up to its `args`.
    pub(crate) me: Vec<OsString>,
    pub(crate) servers: &'a dyn Servers,
    /// What messages begin with.
    pub(crate) program: &'static str,
}

impl Front<'_> {
    pub(crate) fn main(&self, what: &What) -> Result<i32> {
        unless_gone(match what {
            What::List(list) => self.list(list),
            What::Log { follow, job } => self.log(job, *follow),
            What::Wait { job } => self.wait(job),
            What::Cancel { job } => self.simple("cancel", job),
            What::Remove { job } => self.simple("remove", job),
        })
    }

    /// Something for the user that is not the answer. That it cannot be written changes
    /// nothing.
    fn say(&self, text: &str) {
        let _ = writeln!(io::stderr(), "{}: {}", self.program, plain(text));
    }

    fn command(&self, server: &str, args: &[OsString], silent: bool) -> Result<Command> {
        if server != LOCAL {
            let mut command = self.servers.command(server, args, silent)?;
            command.stdin(Stdio::null());
            return Ok(command);
        }
        let mut command = Command::new(&self.me[0]);
        command.args(&self.me[1..]).args(args).stdin(Stdio::null());
        Ok(command)
    }

    /// `run` gets a command and returns its exit status, and what it wants. If the program
    /// is not there yet, it gets another one once it is.
    pub(crate) fn ask<T>(
        &self,
        (server, silent): (&str, bool),
        args: &[OsString],
        mut run: impl FnMut(Command) -> Result<(Option<i32>, T)>,
    ) -> Result<(Option<i32>, T)> {
        let first = run(self.command(server, args, silent)?)?;
        let starts = args.first().is_some_and(|what| what == "run");
        let is_missing = first.0 == Some(MISSING) || first.0 == Some(NEVER) && starts;
        if !is_missing || server == LOCAL {
            return Ok(first);
        }
        self.servers.install(server, silent)?;
        run(self.command(server, args, silent)?)
    }

    fn list(&self, list: &List) -> Result<i32> {
        let list_of_servers = Remembered::read();
        let servers: Vec<_> = match &list.servers[..] {
            [] => list_of_servers.servers.keys().cloned().collect(),
            servers => servers.to_vec(),
        };
        if servers.is_empty() {
            self.say("no job was started from here");
            return Ok(0);
        }
        // The user can answer one ssh, but not several at once.
        let silent = servers.len() > 1;
        let (send, answers) = std::sync::mpsc::channel();
        let (mut code, mut forgotten) = (0, Vec::new());
        std::thread::scope(|scope| {
            for server in &servers {
                let send = send.clone();
                scope.spawn(move || send.send((server, self.entries(server, silent))));
            }
            drop(send);
            // One that does not answer holds up none of the others.
            for (server, entries) in answers {
                match entries {
                    Ok(entries) => {
                        if entries.is_empty() {
                            // It need not be asked again.
                            forgotten.push(server);
                        }
                        show(server, &entries, list.json)?;
                    }
                    Err(error) => {
                        self.say(&format!("{server}: {error:#}"));
                        code = 1;
                        if list_of_servers.servers.get(server) == Some(&false) {
                            // It may not exist at all.
                            self.say(&format!("{server} never answered, and is not asked again"));
                            forgotten.push(server);
                        }
                    }
                }
            }
            anyhow::Ok(())
        })?;
        if !forgotten.is_empty() {
            list_of_servers.forget(&forgotten);
        }
        Ok(code)
    }

    fn entries(&self, server: &str, silent: bool) -> Result<Vec<Entry>> {
        ensure!(is_server(server), "this is no name of a server");
        let (code, output) = self.ask((server, silent), &["list".into()], |mut command| {
            let errors = if silent {
                Stdio::piped()
            } else {
                Stdio::inherit()
            };
            let output = command.stderr(errors).output()?;
            Ok((output.status.code(), output))
        })?;
        if code == Some(NEVER) {
            return Ok(Vec::new());
        }
        if code != Some(0) {
            let errors = String::from_utf8_lossy(&output.stderr);
            let last = errors.lines().rfind(|line| !line.trim().is_empty());
            bail!("{}", last.unwrap_or("no answer").trim());
        }
        let answer = answer_in(&output.stdout).context("no answer")?;
        let text = String::from_utf8_lossy(answer);
        let entries = text.lines().map(serde_json::from_str);
        let mut entries: Vec<Entry> = entries.collect::<Result<_, _>>().context("no list")?;
        entries.sort_by_key(|entry| entry.age);
        Ok(entries)
    }

    fn simple(&self, what: &str, job: &Which) -> Result<i32> {
        let (server, id) = job.parts()?;
        let args = [what.into(), id.into()];
        let (code, ()) = self.ask((server, false), &args, |mut command| {
            let status = command.stdout(Stdio::null()).status()?;
            Ok((status.code(), ()))
        })?;
        match code {
            Some(0) => Ok(0),
            Some(NEVER) => bail!("there are no jobs on {server}"),
            Some(NO_CONNECTION) => bail!("no connection to {server}"),
            _ => Ok(1),
        }
    }

    /// Ask for an answer that takes long, and give what comes to `take`. It goes on after
    /// the connection was lost, with other `args`. False if the server has said why there
    /// is no answer.
    fn long(
        &self,
        server: &str,
        mut args: impl FnMut() -> Vec<OsString>,
        mut take: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<bool> {
        let mut has_answered = false;
        loop {
            let (code, errors) = self.ask((server, false), &args(), |mut command| {
                // That there is no connection is no news once this goes on by itself.
                let errors = match has_answered {
                    true => Stdio::piped(),
                    false => Stdio::inherit(),
                };
                let child = command.stdout(Stdio::piped()).stderr(errors).spawn()?;
                let mut child = Stopped(child);
                has_answered |= child.read(&mut take)?;
                let mut errors = String::new();
                if let Some(mut said) = child.0.stderr.take() {
                    let _ = said.read_to_string(&mut errors);
                }
                Ok((child.0.wait()?.code(), errors))
            })?;
            match code {
                Some(0) => return Ok(true),
                Some(NEVER) => bail!("there are no jobs on {server}"),
                Some(NO_CONNECTION) if has_answered => {
                    self.say(&format!("no connection to {server}; trying again"));
                    std::thread::sleep(AGAIN);
                }
                Some(NO_CONNECTION) => bail!("no connection to {server}"),
                _ => {
                    for error in errors.lines() {
                        self.say(error);
                    }
                    return Ok(false);
                }
            }
        }
    }

    fn log(&self, job: &Which, follow: bool) -> Result<i32> {
        let (server, id) = job.parts()?;
        let shown = std::cell::Cell::new(0u64);
        let what = if follow { "follow" } else { "log" };
        let args = || vec![what.into(), id.into(), shown.get().to_string().into()];
        let is_all = self.long(server, args, |some| {
            let mut out = io::stdout().lock();
            out.write_all(some)?;
            out.flush()?;
            shown.set(shown.get() + some.len() as u64);
            Ok(())
        })?;
        Ok(i32::from(!is_all))
    }

    fn wait(&self, job: &Which) -> Result<i32> {
        let (server, id) = job.parts()?;
        let answer = std::cell::RefCell::new(Vec::new());
        let args = || {
            answer.borrow_mut().clear();
            vec!["wait".into(), id.into()]
        };
        let is_all = self.long(server, args, |some| {
            answer.borrow_mut().extend(some);
            Ok(())
        })?;
        if !is_all {
            return Ok(1);
        }
        let entry: Entry = serde_json::from_slice(&answer.borrow()).context("no answer")?;
        entry.code.ok_or_else(|| match &entry.elsewhere {
            Some(host) => anyhow!("only {} can tell how {} ended", plain(host), job.job),
            None => anyhow!(
                "{} ended without saying how. It was killed, or the machine restarted",
                job.job
            ),
        })
    }
}

impl Which {
    fn parts(&self) -> Result<(&str, &str)> {
        let parts = self.job.rsplit_once(':');
        let parts = parts.filter(|(server, id)| is_server(server) && !id.is_empty());
        parts.with_context(|| {
            format!(
                "{}: name the job as SERVER:JOB, as the list shows it",
                self.job
            )
        })
    }
}

/// Not something that ssh takes for an option.
pub(crate) fn is_server(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('-') && !name.contains(|ch: char| ch.is_whitespace())
}

/// Names and notes can come from anywhere, so they must not control the terminal.
fn plain(text: &str) -> String {
    let shown = |ch: char| if ch.is_control() { '\u{fffd}' } else { ch };
    text.chars().map(shown).collect()
}

fn ago(seconds: u64) -> String {
    match seconds {
        0..=119 => format!("{seconds} s"),
        120..=7199 => format!("{} min", seconds / 60),
        7200..=172_799 => format!("{} h", seconds / 3600),
        _ => format!("{} days", seconds / 86_400),
    }
}

fn show(server: &str, entries: &[Entry], json: bool) -> Result<()> {
    let mut text = String::new();
    let ids: Vec<_> = (entries.iter())
        .map(|entry| format!("{server}:{}", entry.id))
        .collect();
    let width = ids.iter().map(String::len).max().unwrap_or(0);
    let names = entries
        .iter()
        .map(|entry| shortened(&entry.name).chars().count());
    let name_width = names.max().unwrap_or(0);
    for (id, entry) in ids.iter().zip(entries) {
        if json {
            let mut value = serde_json::to_value(entry)?;
            value["job"] = id.as_str().into();
            value["server"] = server.into();
            writeln!(text, "{value}")?;
            continue;
        }
        let (state, more) = describe(entry);
        let name = shortened(&entry.name);
        let line = format!(
            "{:<width$}  {state:<16}  {name:<name_width$}  {more}",
            plain(id)
        );
        writeln!(text, "{}", line.trim_end())?;
    }
    io::stdout().write_all(text.as_bytes())?;
    Ok(())
}

/// So that the rest still fits beside it.
fn shortened(name: &str) -> String {
    let name = plain(name);
    if name.chars().count() <= 40 {
        return name;
    }
    let mut short: String = name.chars().take(39).collect();
    short.push('…');
    short
}

fn describe(entry: &Entry) -> (String, String) {
    let state = match entry.state {
        State::Running => format!("running {}", ago(entry.age)),
        State::Done => "done".into(),
        State::Failed => format!("failed ({})", entry.code.unwrap_or(1)),
        State::Cancelled => "cancelled".into(),
        State::Lost => "lost".into(),
        State::Unknown => "unknown".into(),
    };
    let more = match entry.state {
        State::Running => (entry.status.as_ref()).map_or_else(String::new, |status| {
            let part = (status.done.saturating_mul(100)).checked_div(status.total);
            let part = part.map(|part| format!("{}% ", part.min(100)));
            part.unwrap_or_default() + &plain(&status.note)
        }),
        State::Lost => format!(
            "began {} ago; killed, or the machine restarted",
            ago(entry.age)
        ),
        State::Unknown => match &entry.elsewhere {
            Some(host) => format!("ask {}, where it began {} ago", plain(host), ago(entry.age)),
            None => "a newer version has started it".into(),
        },
        _ => format!("{} ago", ago(entry.ended.unwrap_or(0))),
    };
    (state, more)
}

/// Does not go on without this process, which may have no use for it any more.
struct Stopped(Child);

impl Drop for Stopped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Stopped {
    /// Give what comes to `take`. Returns whether that was an answer.
    fn read(&mut self, take: &mut impl FnMut(&[u8]) -> Result<()>) -> Result<bool> {
        let mut output = self.0.stdout.take().context("no output")?;
        let (mut some, mut before) = (vec![0; 1 << 16], Some(Vec::new()));
        loop {
            wait_for_more(&output)?;
            let read = output.read(&mut some)?;
            if read == 0 {
                return Ok(before.is_none());
            }
            let Some(greeting) = &mut before else {
                take(&some[..read])?;
                continue;
            };
            greeting.extend_from_slice(&some[..read]);
            if let Some(answer) = answer_in(greeting) {
                take(answer)?;
                before = None;
            }
        }
    }
}

/// Returns once there is something to read from `output`, or fails once nobody reads what
/// this process writes. A command that says nothing for hours would not tell.
fn wait_for_more(output: &impl AsRawFd) -> Result<()> {
    let poll = |fd, events| libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    let own = libc::STDOUT_FILENO;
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

/// What comes after [`serve::HERE`]. Before that can be what a login shell says.
fn answer_in(output: &[u8]) -> Option<&[u8]> {
    let mut places = output.windows(serve::HERE.len());
    let at = places.position(|place| place == serve::HERE)?;
    Some(&output[at + serve::HERE.len()..])
}

/// What a server says that was asked to start a job.
pub(crate) struct Started {
    /// The exit status. None if ssh was killed.
    pub(crate) code: Option<i32>,
    /// Then the job can have begun even if there is no ID.
    was_reached: bool,
    pub(crate) id: Option<String>,
}

impl Started {
    pub(crate) fn new((code, output): (Option<i32>, Vec<u8>)) -> Self {
        let answer = answer_in(&output);
        let id = String::from_utf8_lossy(answer.unwrap_or_default());
        let id = Some(id.trim().to_owned());
        Self {
            code,
            was_reached: answer.is_some(),
            id: id.filter(|id| code == Some(0) && !id.is_empty()),
        }
    }

    /// Whether nobody can tell if there is a job now.
    pub(crate) fn is_unclear(&self) -> bool {
        let was_lost = matches!(self.code, None | Some(NO_CONNECTION));
        self.id.is_none() && was_lost && self.was_reached
    }
}

/// Have `server` start a job. `ask` returns the exit status, and what came. The server is
/// on the list before that, so that the job can be found even if the answer gets lost.
pub(crate) fn start(
    server: &str,
    ask: impl FnOnce() -> Result<(Option<i32>, Vec<u8>)>,
) -> Result<Started> {
    remember(server, false)?;
    let started = Started::new(ask()?);
    if started.was_reached {
        remember(server, true)?;
    }
    Ok(started)
}

/// The servers to ask, and whether each has ever answered.
struct Remembered {
    servers: BTreeMap<String, bool>,
    /// What the file was then. Another one takes its place with every change.
    file: Option<(u64, i64, i64)>,
}

impl Remembered {
    fn read() -> Self {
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
    fn forget(&self, servers: &[&String]) {
        let _ = change(|now| {
            if now.file == self.file {
                now.servers.retain(|server, _| !servers.contains(&server));
            }
        });
    }
}

/// This makes a new file every time, so that nobody forgets the server who looked before.
fn remember(server: &str, has_answered: bool) -> Result<()> {
    let change = change(|now| {
        let known = now.servers.entry(server.to_owned()).or_default();
        *known |= has_answered;
        now.file = None;
    });
    change.context("remember the server")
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
