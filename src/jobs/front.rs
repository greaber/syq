//! What people type, on any machine. It asks the machines that have the jobs ([`serve`]).

use super::*;
use anyhow::{anyhow, bail};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io::{Read, Seek, Write};
use std::process::{Command, Stdio};

/// The exit status of a server that does not have the program yet.
pub(crate) const MISSING: i32 = 125;
/// That of an `ssh` that has no connection, or lost it.
const NO_CONNECTION: i32 = 255;
/// This machine, which needs no login.
pub(crate) const LOCAL: &str = "localhost";
/// How often to try again to reach a server that did answer before.
const AGAIN: Duration = Duration::from_secs(3);

/// How to reach the program on servers.
pub(crate) trait Servers: Sync {
    /// Runs the program there with `args`. It must not ask the user anything if `silent`.
    fn command(&self, server: &str, args: &[OsString], silent: bool) -> Result<Command>;
    /// Put the program there.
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
    /// Wait until a job ends, and exit with its status
    Wait {
        #[command(flatten)]
        job: Which,
    },
    /// Stop a job and what it has started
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

#[derive(Debug, clap::Args)]
pub(crate) struct Run {
    /// Run the command in this directory. Without it, that is your home directory on a
    /// server, or the current one on this machine
    #[arg(short = 'C', long, value_name = "DIR")]
    pub(crate) directory: Option<PathBuf>,
    /// What the list calls the job, instead of its command
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// Where to run it, as you would tell ssh. Without it, on this machine
    #[arg(value_name = "SERVER")]
    pub(crate) server: Option<String>,
    /// The command and its arguments
    #[arg(last = true, required = true, value_name = "COMMAND")]
    pub(crate) command: Vec<OsString>,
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
    fn ask<T>(
        &self,
        (server, silent): (&str, bool),
        args: &[OsString],
        mut run: impl FnMut(Command) -> Result<(Option<i32>, T)>,
    ) -> Result<(Option<i32>, T)> {
        let first = run(self.command(server, args, silent)?)?;
        if first.0 != Some(MISSING) || server == LOCAL {
            return Ok(first);
        }
        self.servers.install(server, silent)?;
        run(self.command(server, args, silent)?)
    }

    pub(crate) fn run(&self, run: &Run) -> Result<i32> {
        let server = run.server.as_deref().unwrap_or(LOCAL);
        ensure!(is_server(server), "{server} is no name of a server");
        let mut args: Vec<OsString> = vec!["run".into()];
        if let Some(name) = &run.name {
            args.extend(["--name".into(), name.into()]);
        }
        let directory = match &run.directory {
            directory if server != LOCAL => directory.clone(),
            // From where the user is.
            directory => Some(std::env::current_dir()?.join(directory.clone().unwrap_or_default())),
        };
        if let Some(directory) = directory {
            args.extend(["--directory".into(), directory.into()]);
        }
        args.push("--".into());
        args.extend(run.command.iter().cloned());
        let started = start(server, || {
            self.ask((server, false), &args, |mut command| {
                let output = command.stderr(Stdio::inherit()).output()?;
                Ok((output.status.code(), output.stdout))
            })
        })?;
        let Some(id) = started.id else {
            match started.code {
                Some(NO_CONNECTION) if started.was_reached => bail!(
                    "the connection to {server} was lost. `{} list` shows whether the job has begun",
                    self.program
                ),
                Some(NO_CONNECTION) => bail!("no connection to {server}"),
                _ => bail!("the job did not start"),
            }
        };
        writeln!(io::stdout(), "{server}:{id}")?;
        Ok(0)
    }

    fn list(&self, list: &List) -> Result<i32> {
        let servers = match &list.servers[..] {
            [] => remembered().into_iter().collect(),
            servers => servers.to_vec(),
        };
        if servers.is_empty() {
            self.say("no job was started from here");
            return Ok(0);
        }
        // The user can answer one ssh, but not several at once.
        let silent = servers.len() > 1;
        let (send, answers) = std::sync::mpsc::channel();
        let mut code = 0;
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
                            forget(server);
                        }
                        show(server, &entries, list.json)?;
                    }
                    Err(error) => {
                        self.say(&format!("{server}: {error:#}"));
                        code = 1;
                    }
                }
            }
            anyhow::Ok(())
        })?;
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
        if code != Some(0) {
            let errors = String::from_utf8_lossy(&output.stderr);
            let last = errors.lines().rfind(|line| !line.trim().is_empty());
            bail!("{}", last.unwrap_or("no answer").trim());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let entries = text.lines().map(serde_json::from_str);
        let mut entries: Vec<Entry> = entries.collect::<Result<_, _>>().context("no list")?;
        entries.sort_by_key(|entry| entry.age);
        Ok(entries)
    }

    fn simple(&self, what: &str, job: &Which) -> Result<i32> {
        let (server, id) = job.parts()?;
        let args = [what.into(), id.into()];
        let (code, ()) = self.ask((server, false), &args, |mut command| {
            Ok((command.status()?.code(), ()))
        })?;
        Ok(code.unwrap_or(1))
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
            let (code, ()) = self.ask((server, false), &args(), |mut command| {
                // A lost connection is none of the user's errors once this goes on by itself.
                let errors = if has_answered {
                    Stdio::null()
                } else {
                    Stdio::inherit()
                };
                let mut child = command.stdout(Stdio::piped()).stderr(errors).spawn()?;
                let mut output = child.stdout.take().context("no output")?;
                let mut here = vec![0; serve::HERE.len()];
                if output.read_exact(&mut here).is_ok() && here == serve::HERE {
                    has_answered = true;
                    let mut some = vec![0; 1 << 16];
                    loop {
                        let read = output.read(&mut some)?;
                        if read == 0 {
                            break;
                        }
                        take(&some[..read])?;
                    }
                }
                Ok((child.wait()?.code(), ()))
            })?;
            match code {
                Some(0) => return Ok(true),
                Some(NO_CONNECTION) if has_answered => {
                    self.say(&format!("no connection to {server}; trying again"));
                    std::thread::sleep(AGAIN);
                }
                Some(NO_CONNECTION) => bail!("no connection to {server}"),
                _ => return Ok(false),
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
fn is_server(name: &str) -> bool {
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
        State::Unknown => {
            let host = entry.elsewhere.as_deref().unwrap_or("another machine");
            format!("runs on {}", plain(host))
        }
        _ => format!("{} ago", ago(entry.ended.unwrap_or(0))),
    };
    (state, more)
}

/// What a server says that was asked to start a job.
pub(crate) struct Started {
    /// The exit status.
    pub(crate) code: Option<i32>,
    /// The job is not known if the connection was lost, but can have begun.
    pub(crate) was_reached: bool,
    pub(crate) id: Option<String>,
}

/// Have `server` start a job. `ask` returns the exit status, and what came. The server is
/// on the list before that, so that the job can be found even if the answer gets lost.
pub(crate) fn start(
    server: &str,
    ask: impl FnOnce() -> Result<(Option<i32>, Vec<u8>)>,
) -> Result<Started> {
    let is_new = !remembered().contains(server);
    remember(server)?;
    let (code, output) = ask().inspect_err(|_| {
        if is_new {
            forget(server);
        }
    })?;
    let answer = output.strip_prefix(serve::HERE);
    if answer.is_none() && is_new {
        forget(server);
    }
    let id = String::from_utf8_lossy(answer.unwrap_or_default())
        .trim()
        .to_owned();
    let id = Some(id).filter(|id| code == Some(0) && !id.is_empty());
    if id.is_some() {
        // Somebody may have found no jobs there meanwhile, and forgotten it.
        remember(server)?;
    }
    Ok(Started {
        code,
        was_reached: answer.is_some(),
        id,
    })
}

/// Change the list of servers to ask, one per line. Several can do that at once.
fn change(with: impl FnOnce(&mut BTreeSet<String>)) -> Result<()> {
    let root = make_root()?;
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).create(true).truncate(false);
    let mut file = options.mode(0o600).open(root.join("servers"))?;
    // SAFETY: the descriptor is open.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    let before: BTreeSet<_> = text.lines().map(str::to_owned).collect();
    let mut servers = before.clone();
    with(&mut servers);
    if servers != before {
        let text: String = servers.iter().map(|server| format!("{server}\n")).collect();
        file.rewind()?;
        file.set_len(0)?;
        file.write_all(text.as_bytes())?;
    }
    Ok(())
}

pub(crate) fn remember(server: &str) -> Result<()> {
    change(|servers| {
        servers.insert(server.to_owned());
    })
    .context("remember the server")
}

/// One that has no jobs any more need not be asked again. That this fails does no harm.
fn forget(server: &str) {
    let _ = change(|servers| {
        servers.remove(server);
    });
}

fn remembered() -> BTreeSet<String> {
    let text = root().and_then(|root| Ok(fs::read_to_string(root.join("servers"))?));
    text.unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// `words` as one line for the shell of a server.
pub(crate) fn line<'a>(words: impl IntoIterator<Item = &'a OsStr>) -> OsString {
    let words: Vec<_> = words.into_iter().map(run::quoted).collect();
    words.join(OsStr::new(" "))
}
