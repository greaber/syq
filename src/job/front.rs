//! What people type. It asks this machine or servers for their side ([`serve`]).

use super::run::{is_id, new_start};
use super::serve::Watcher;
use super::servers::{remember, start, Answer, Options, Remembered, AGAIN, NO_CONNECTION};
use super::*;
use anyhow::{anyhow, bail};
use clap::{CommandFactory, FromArgMatches};
use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::process::Stdio;

/// Run commands that go on without you, on servers or here, and follow and stop them
#[derive(Debug, clap::Parser)]
#[command(name = "syq job")]
struct Jobs {
    #[command(subcommand)]
    what: Option<What>,
    #[command(flatten)]
    options: Options,
}

#[derive(Debug, clap::Subcommand)]
enum What {
    /// Start a command, and print the name of the job
    ///
    /// The command goes on when you log out, close the laptop or lose the network. The job
    /// lasts until the command has ended, and what that has started in the background. It
    /// runs in the environment that you get when you log in.
    Run(Run),
    /// List jobs, those that began last first
    List(List),
    /// Show what a job has printed, or have a command read that on its server
    Log(Log),
    /// Wait until a job ends, and exit with the status of its command, or with 255 if nobody
    /// can tell that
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

#[derive(Debug, clap::Args)]
struct Run {
    /// Run the command in this directory. Without it, that is your home directory on a
    /// server, or the current one on this machine
    #[arg(short = 'C', long, value_name = "DIR")]
    cwd: Option<PathBuf>,
    /// What the list calls the job, instead of its command
    #[arg(long)]
    name: Option<String>,
    /// Give the command a terminal to write to, as `ssh -t` does. Many programs hold their
    /// output back without one
    #[arg(short = 't', long)]
    terminal: bool,
    /// Where to run it, as you would tell ssh. Without this, on this machine
    #[arg(value_name = "SERVER", value_parser = server)]
    server: Option<String>,
    /// The command and its arguments
    #[arg(last = true, required = true, value_name = "COMMAND")]
    command: Vec<OsString>,
}

#[derive(Debug, Default, clap::Args)]
struct List {
    /// Print one JSON object per job
    #[arg(long)]
    json: bool,
    /// Only these jobs, or those of these servers. Without this, all here and on servers where
    /// some were started from here
    #[arg(value_name = "SERVER[:JOB]", value_parser = target)]
    targets: Vec<Target>,
}

#[derive(Debug, clap::Args)]
struct Log {
    /// Go on until the job ends. That you stop watching does not stop it
    #[arg(short, long, conflicts_with = "command")]
    follow: bool,
    #[command(flatten)]
    job: Which,
    /// Run this command where the log is, and let it read that, such as `tail -n 50`
    #[arg(last = true, value_name = "COMMAND")]
    command: Vec<OsString>,
}

#[derive(Debug, clap::Args)]
struct Which {
    /// The job, as `run` and `list` show it. One on this machine has no SERVER
    #[arg(value_name = "SERVER:JOB", value_parser = named)]
    job: Name,
}

/// Which job, and where. None is this machine.
#[derive(Clone, Debug, PartialEq)]
struct Name {
    server: Option<String>,
    id: String,
}

#[derive(Clone, Debug)]
enum Target {
    Server(String),
    Job(Name),
}

impl std::fmt::Display for Name {
    fn fmt(&self, to: &mut std::fmt::Formatter) -> std::fmt::Result {
        let server = self.server.as_deref().unwrap_or_default();
        write!(to, "{}:{}", plain(server), plain(&self.id))
    }
}

fn server(text: &str) -> std::result::Result<String, String> {
    // Not something that ssh takes for an option.
    let is_server =
        !text.is_empty() && !text.starts_with('-') && !text.contains(|ch: char| ch.is_whitespace());
    let error = || "this is no name of a server".to_owned();
    is_server.then(|| text.to_owned()).ok_or_else(error)
}

fn named(text: &str) -> std::result::Result<Name, String> {
    let parts = text.rsplit_once(':').filter(|(_, id)| is_id(id));
    let error =
        "name the job as `syq job list` shows it, such as nas:k9v4x, or :k9v4x on this machine";
    let (at, id) = parts.ok_or(error)?;
    let server = match at {
        "" => None,
        at => Some(server(at)?),
    };
    let id = id.to_owned();
    Ok(Name { server, id })
}

fn target(text: &str) -> std::result::Result<Target, String> {
    // A port behind a colon does not look like a job.
    match named(text) {
        Ok(job) => Ok(Target::Job(job)),
        Err(error) if text.starts_with(':') => Err(error),
        Err(_) => server(text).map(Target::Server),
    }
}

pub(crate) fn command_for_help() -> clap::Command {
    crate::help::configure(
        Jobs::command()
            .before_help("Examples:\n  syq job run nas -- python train.py\n  syq job list\n  syq job log -f nas:k9v4x\n  syq job log nas:k9v4x -- tail -n 50\n  syq job cancel nas:k9v4x")
            .long_about("Run commands that go on without you, on servers or on this machine, and follow and stop them. Copies that you start with `syq cp --detach` are such jobs, too. Without a subcommand, this lists all jobs."),
    )
}

pub(crate) fn main(args: &[OsString]) -> Result<i32> {
    let words = std::iter::once("syq job".into()).chain(args.iter().cloned());
    let matches = command_for_help().try_get_matches_from(words)?;
    let Jobs { what, options } = Jobs::from_arg_matches(&matches)?;
    let front = Front { options };
    match &what.unwrap_or(What::List(List::default())) {
        What::Run(run) => front.run(run),
        What::List(list) => unless_gone(front.list(list)),
        What::Log(log) if log.command.is_empty() => unless_gone(front.log(log)),
        What::Log(log) => front.filter(log),
        What::Wait { job } => Ok(front.wait(&job.job).unwrap_or_else(|error| {
            // Any other status could be that of the command.
            say(&format!("{error:#}"));
            NO_CONNECTION
        })),
        What::Cancel { job } => front.simple("cancel", &job.job),
        What::Remove { job } => front.simple("remove", &job.job),
    }
}

/// Something for the user that is not the answer. That it cannot be written changes nothing.
fn say(text: &str) {
    let _ = writeln!(io::stderr(), "syq job: {}", plain(text));
}

/// How to ask.
#[derive(Clone, Copy, Default)]
struct How {
    /// The user cannot be asked anything.
    silent: bool,
    /// Errors are kept for later, rather than shown at once.
    keeps_errors: bool,
    /// What comes is printed, and nothing goes on once nobody reads that.
    prints: bool,
}

type Take<'a> = &'a mut dyn FnMut(&[u8]) -> Result<()>;

/// Gives all that is written there to somebody.
struct Taker<'a>(Take<'a>);

impl io::Write for Taker<'_> {
    fn write(&mut self, some: &[u8]) -> io::Result<usize> {
        let taken = (self.0)(some);
        taken.map_err(|error| error.downcast().unwrap_or_else(io::Error::other))?;
        Ok(some.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Front {
    options: Options,
}

impl Front {
    /// Ask a server, or this machine, and give what comes to `take`. Returns the exit status.
    fn ask(
        &self,
        server: Option<&str>,
        args: &[OsString],
        how: How,
        take: Take,
    ) -> Result<(Option<i32>, Answer)> {
        let Some(server) = server else {
            let code = serve::answer(args, &mut Taker(take), Watcher::near(how.prints))?;
            let came = true;
            let errors = Vec::new();
            return Ok((Some(code), Answer { came, errors }));
        };
        let has_answered = |answer: &Answer| answer.came;
        self.options
            .ask((server, how.silent), args, has_answered, |command| {
                Answer::read(command, how.keeps_errors, how.prints, take)
            })
    }

    fn run(&self, run: &Run) -> Result<i32> {
        let mut args: Vec<OsString> = vec!["run".into()];
        let name = new_start()?;
        if run.server.is_some() {
            args.extend(["--start".into(), (&name).into()]);
        }
        if let Some(name) = &run.name {
            args.extend(["--name".into(), name.into()]);
        }
        args.extend(run.terminal.then(|| "--terminal".into()));
        let directory = match (&run.cwd, &run.server) {
            (directory, Some(_)) => directory.clone(),
            // From where the user is.
            (directory, None) => {
                let here = std::env::current_dir()?;
                Some(match directory {
                    Some(directory) => here.join(directory),
                    None => here,
                })
            }
        };
        if let Some(directory) = directory {
            args.extend(["--directory".into(), directory.into()]);
        }
        args.push("--".into());
        args.extend(run.command.iter().cloned());
        let Some(server) = &run.server else {
            let mut id = Vec::new();
            let code = serve::answer(&args, &mut id, Watcher::near(false))?;
            ensure!(code == 0, "the job did not start");
            write!(io::stdout(), ":{}", String::from_utf8_lossy(&id))?;
            return Ok(0);
        };
        let is_remembered = self.options.are_plain();
        let again = ["begun".into(), name.into()];
        let started = start("syq job", server, is_remembered, |is_again| {
            let args = if is_again { &again[..] } else { &args };
            let came = |output: &Vec<u8>| servers::answer_in(output).is_some();
            self.options
                .ask((server, false), args, came, |mut command| {
                    let output = command.stderr(Stdio::inherit()).output()?;
                    Ok((output.status.code(), output.stdout))
                })
        })?;
        let Some(id) = started.id else {
            match started.code {
                _ if started.is_unclear() => bail!("the connection to {server} was lost. `syq job list {server}` shows whether the job has begun"),
                // That it was lost in the first moment looks the same.
                Some(NO_CONNECTION) => bail!("no connection to {server}. If it was lost just now, `syq job list {server}` shows whether the job has begun"),
                _ => bail!("the job did not start"),
            }
        };
        writeln!(io::stdout(), "{server}:{id}")?;
        Ok(0)
    }

    fn list(&self, list: &List) -> Result<i32> {
        let remembered = Remembered::read();
        // For each place, the jobs that are wanted. None are all.
        let mut places: Vec<(Option<&str>, Vec<&str>)> = Vec::new();
        for target in &list.targets {
            let (server, id) = match target {
                Target::Server(server) => (Some(&**server), None),
                Target::Job(job) => (job.server.as_deref(), Some(&*job.id)),
            };
            match places.iter_mut().find(|(place, _)| *place == server) {
                Some((_, ids)) if ids.is_empty() || id.is_none() => ids.clear(),
                Some((_, ids)) => ids.extend(id),
                None => places.push((server, id.into_iter().collect())),
            }
        }
        if places.is_empty() {
            places.push((None, Vec::new()));
            let servers = remembered.servers.keys();
            places.extend(servers.map(|server| (Some(&**server), Vec::new())));
        }
        // The user can answer one ssh, but not several at once.
        let silent = places.iter().filter(|(server, _)| server.is_some()).count() > 1;
        let (send, answers) = std::sync::mpsc::channel();
        let (mut code, mut found, mut forgotten) = (0, 0, Vec::new());
        std::thread::scope(|scope| {
            for (server, ids) in &places {
                let send = send.clone();
                scope.spawn(move || send.send((*server, ids, self.entries(*server, ids, silent))));
            }
            drop(send);
            // One that does not answer holds up none of the others.
            for (server, ids, entries) in answers {
                let known = server.and_then(|server| remembered.servers.get(server).copied());
                match entries {
                    Ok(entries) => {
                        found += entries.len();
                        show(server, &entries, list.json)?;
                        let is_there = |id: &&&str| !entries.iter().any(|entry| entry.id == ***id);
                        for id in ids.iter().filter(is_there) {
                            say(&format!(
                                "there is no job {}:{id}",
                                server.unwrap_or_default()
                            ));
                            code = 1;
                        }
                        let Some(server) = server.filter(|_| ids.is_empty()) else {
                            continue;
                        };
                        if entries.is_empty() {
                            // It need not be asked again.
                            forgotten.push(server);
                        } else if known == Some(false) {
                            let _ = remember(server, true);
                        }
                    }
                    Err(error) => {
                        say(&match server {
                            Some(server) => format!("{server}: {error:#}"),
                            None => format!("{error:#}"),
                        });
                        code = 1;
                        if let Some(server) = server.filter(|_| known == Some(false)) {
                            // It may not exist at all.
                            say(&format!(
                                "{server} never answered. It is not asked again unless you name it"
                            ));
                            forgotten.push(server);
                        }
                    }
                }
            }
            anyhow::Ok(())
        })?;
        if !forgotten.is_empty() {
            remembered.forget(&forgotten);
        }
        if list.targets.is_empty() && found == 0 && code == 0 {
            say("there are no jobs here or on servers where some were started from here");
        }
        Ok(code)
    }

    fn entries(&self, server: Option<&str>, ids: &[&str], silent: bool) -> Result<Vec<Entry>> {
        let output = RefCell::new(Vec::new());
        let mut args: Vec<OsString> = vec!["list".into()];
        args.extend(ids.iter().map(Into::into));
        let how = How {
            silent,
            keeps_errors: silent,
            prints: false,
        };
        let (code, answer) = self.ask(server, &args, how, &mut |some| {
            output.borrow_mut().extend(some);
            Ok(())
        })?;
        if code != Some(0) || !answer.came {
            bail!("{}", answer.errors.last().map_or("no answer", |last| last));
        }
        let output = output.into_inner();
        let text = String::from_utf8_lossy(&output);
        let entries = text.lines().map(serde_json::from_str);
        let mut entries: Vec<Entry> = entries.collect::<Result<_, _>>().context("no list")?;
        entries.sort_by_key(|entry| entry.age);
        Ok(entries)
    }

    fn simple(&self, what: &str, job: &Name) -> Result<i32> {
        let args = [what.into(), (&job.id).into()];
        let server = job.server.as_deref();
        let (code, answer) = self.ask(server, &args, How::default(), &mut |_| Ok(()))?;
        answer.check(server.unwrap_or_default(), code)?;
        Ok(i32::from(code != Some(0)))
    }

    /// Ask for an answer that takes long, and give what comes to `take`. It goes on after
    /// the connection was lost, with other `args`. If it `prints`, it ends once nobody reads
    /// that. False if the server has said why there is no answer.
    fn long(
        &self,
        server: Option<&str>,
        prints: bool,
        args: impl Fn() -> Vec<OsString>,
        take: Take,
    ) -> Result<bool> {
        let (mut has_answered, mut said) = (false, String::new());
        loop {
            // That there is no connection is no news once this goes on by itself.
            let how = How {
                silent: false,
                keeps_errors: has_answered,
                prints,
            };
            let (code, answer) = self.ask(server, &args(), how, take)?;
            let server = server.unwrap_or_default();
            if code == Some(NO_CONNECTION) && (has_answered || answer.came) {
                if answer.came {
                    (has_answered, said) = (true, String::new());
                }
                let why = answer.errors.last().map_or("no connection", |last| last);
                if said != why {
                    say(&format!("{server}: {why}; trying again"));
                    said = why.to_owned();
                }
                std::thread::sleep(AGAIN);
                continue;
            }
            for error in &answer.errors {
                say(error);
            }
            answer.check(server, code)?;
            return Ok(code == Some(0));
        }
    }

    fn log(&self, log: &Log) -> Result<i32> {
        let Name { server, id } = &log.job.job;
        let shown = Cell::new(0u64);
        let what = if log.follow { "follow" } else { "log" };
        let args = || vec![what.into(), id.into(), shown.get().to_string().into()];
        let is_all = self.long(server.as_deref(), true, args, &mut |some| {
            print(some)?;
            shown.set(shown.get() + some.len() as u64);
            Ok(())
        })?;
        Ok(i32::from(!is_all))
    }

    /// Have a command read the log where that is, and exit as it does.
    fn filter(&self, log: &Log) -> Result<i32> {
        let Name { server, id } = &log.job.job;
        let mut args = vec!["filter".into(), id.into()];
        args.extend(log.command.iter().cloned());
        let how = How {
            prints: true,
            ..How::default()
        };
        let asked = self.ask(server.as_deref(), &args, how, &mut print);
        let (code, answer) = match asked {
            // Whoever reads that has enough.
            Err(error) if is_gone(&error) => return Ok(0),
            asked => asked?,
        };
        answer.check(server.as_deref().unwrap_or_default(), code)?;
        Ok(code.unwrap_or(1))
    }

    fn wait(&self, job: &Name) -> Result<i32> {
        let answer = RefCell::new(Vec::new());
        let args = || {
            answer.borrow_mut().clear();
            vec!["wait".into(), (&job.id).into()]
        };
        let is_all = self.long(job.server.as_deref(), false, args, &mut |some| {
            answer.borrow_mut().extend(some);
            Ok(())
        })?;
        if !is_all {
            return Ok(NO_CONNECTION);
        }
        let entry: Entry = serde_json::from_slice(&answer.borrow()).context("no answer")?;
        entry
            .code
            .ok_or_else(|| match (&entry.elsewhere, entry.state) {
                (Some(host), _) => anyhow!("only {host} can tell how {job} is"),
                (None, State::Unknown) => anyhow!("nothing there can tell how {job} is"),
                (None, _) => anyhow!(
                    "{job} ended without saying how. It was killed, or the machine restarted"
                ),
            })
    }
}

fn print(some: &[u8]) -> Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(some)?;
    Ok(out.flush()?)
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

fn show(server: Option<&str>, entries: &[Entry], json: bool) -> Result<()> {
    let mut text = String::new();
    let name = |entry: &Entry| Name {
        server: server.map(str::to_owned),
        id: entry.id.clone(),
    };
    let jobs: Vec<_> = entries
        .iter()
        .map(|entry| name(entry).to_string())
        .collect();
    let width = jobs
        .iter()
        .map(|job| job.chars().count())
        .max()
        .unwrap_or(0);
    let names = entries.iter();
    let names = names.map(|entry| shortened(&entry.name).chars().count());
    let name_width = names.max().unwrap_or(0);
    for (job, entry) in jobs.iter().zip(entries) {
        if json {
            let mut value = serde_json::to_value(entry)?;
            value["job"] = job.as_str().into();
            value["server"] = server.into();
            writeln!(text, "{value}")?;
            continue;
        }
        let (state, more) = describe(entry);
        let name = shortened(&entry.name);
        let line = format!("{job:<width$}  {state:<16}  {name:<name_width$}  {more}");
        writeln!(text, "{}", line.trim_end())?;
    }
    print(text.as_bytes())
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

/// For less, a program may well just think.
const SILENT: u64 = 300;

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
        State::Running => {
            let said = entry.status.as_ref().map_or_else(String::new, |status| {
                let part = (status.done.saturating_mul(100)).checked_div(status.total);
                let part = part.map(|part| format!("{}% ", part.min(100)));
                let said = part.unwrap_or_default() + &plain(&status.note);
                said.trim_end().to_owned()
            });
            let silent = entry.silent.filter(|silent| *silent >= SILENT);
            let silent = silent.map(|silent| format!("silent for {}", ago(silent)));
            let parts = [Some(said).filter(|said| !said.is_empty()), silent];
            parts.into_iter().flatten().collect::<Vec<_>>().join("; ")
        }
        State::Lost => format!(
            "began {} ago; killed, or the machine restarted",
            ago(entry.age)
        ),
        State::Unknown => match &entry.elsewhere {
            Some(host) => format!("ask {}, where it began {} ago", plain(host), ago(entry.age)),
            None => "nothing here can read it".into(),
        },
        _ => format!("{} ago", ago(entry.ended.unwrap_or(0))),
    };
    (state, more)
}
