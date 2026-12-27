//! `syq job`: commands that go on without the terminal that started them, and without a
//! daemon. Detached copies are such jobs, too.
//!
//! A job is a directory and one small process, the runner. It starts the command, waits
//! until that and what it has started in the background have ended, writes down how, and
//! ends as well. Everybody else only reads the files. Between jobs, nothing runs.
//!
//! What makes itself a daemon, in a session of its own, does not belong to the job. Many
//! programs leave such a one that stays for hours, as a cache or an ssh connection.
//!
//! The files, in a directory for each job in [`JOBS`]:
//!
//! - `job.json`: what it is, where it runs and when it began ([`Job`]);
//! - `command`: the words of the command, until it runs;
//! - `lock`: held by the runner for as long as it is there, however it ends;
//! - `control`: a named pipe on which the runner hears that it is to stop;
//! - `log`: what the command says;
//! - `status.json`: how far it is, if the command says so ([`STATUS`]);
//! - `session.json`: what else is the job's, if the runner was killed ([`Session`]);
//! - `ready`: it is under way ([`READY`]);
//! - `result.json`: how it ended ([`Outcome`]). Without it, a job of which nothing is left
//!   was killed, or its machine restarted. `lost` is there since somebody first saw that.
//!
//! Several versions of syq can share a home directory. So a reader ignores fields that it does
//! not know, and a change that it could misread needs another [`FORMAT`].

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) mod front;
mod processes;
mod run;
mod scope;
mod serve;
pub(crate) mod servers;
mod terminal;

/// Where jobs are, in the home directory. This is state of syq, which receivers protect.
pub(crate) const JOBS: &str = ".local/state/syq/jobs";

/// A command can replace the file that this variable names with a [`Status`] as JSON.
pub(crate) const STATUS: &str = "JOB_STATUS";
/// A command that was started with `run --ready` creates the file that this names once it
/// is under way.
pub(crate) const READY: &str = "JOB_READY";

pub(crate) use run::new_start;
pub(crate) use serve::main as served;

const FORMAT: u32 = 1;
/// What became of each start, by the name that it was given ([`run::begun`]).
const STARTS: &str = ".starts";
/// Nobody asks for a start again after this long.
const STARTED: Duration = Duration::from_secs(24 * 60 * 60);
/// What has ended is forgotten after this long.
const KEPT: Duration = Duration::from_secs(14 * 24 * 60 * 60);
/// How long a job that is to stop has to do so by itself.
const PATIENCE: Duration = Duration::from_secs(10);

/// How far a command is. Without a `total` it only shows the note.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Status {
    pub(crate) done: u64,
    pub(crate) total: u64,
    /// Such as the speed, or how long it will take.
    pub(crate) note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Job {
    format: u32,
    /// What people see.
    name: String,
    /// Only this machine can tell whether it still runs, and stop it. Several can share
    /// these files.
    machine: String,
    /// What people call that machine.
    host: String,
    began: u64,
    /// The words of the command. A copy has none that would tell anybody more than its name.
    #[serde(default)]
    command: Option<Vec<String>>,
    #[serde(default)]
    directory: Option<String>,
    /// It has a terminal for its output.
    #[serde(default)]
    terminal: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Outcome {
    /// How the command ended: 128 and the signal if one ended it. Never 0 if it was told
    /// to end, as it had not done what it was to do.
    code: i32,
    cancelled: bool,
    /// It did not end by itself when it was told to.
    #[serde(default)]
    killed: bool,
    /// Not all that it wrote to its terminal is in the log.
    #[serde(default)]
    cut: bool,
    ended: u64,
}

/// `session.json`: which processes are the job's ([`processes`]).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Session {
    boot: String,
    id: libc::pid_t,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum State {
    Running,
    Done,
    Failed,
    Cancelled,
    /// It ended without saying how: it was killed, or its machine restarted.
    Lost,
    /// Only another machine, or a newer version, can tell.
    Unknown,
}

/// A job as others see it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) state: State,
    /// How the command ended.
    pub(crate) code: Option<i32>,
    /// Seconds since it began, by the clock of its machine.
    pub(crate) age: u64,
    /// Seconds since it ended.
    pub(crate) ended: Option<u64>,
    /// The machine that knows more, if this one does not.
    pub(crate) elsewhere: Option<String>,
    pub(crate) status: Option<Status>,
    /// Seconds since it last said anything, while it runs.
    pub(crate) silent: Option<u64>,
    pub(crate) command: Option<Vec<String>>,
    pub(crate) directory: Option<String>,
    /// The file with all that it has said, on its machine.
    pub(crate) log: String,
}

/// Whoever wanted the output may not want any more of it, as `head`. That is no failure.
fn unless_gone(done: Result<i32>) -> Result<i32> {
    match done {
        Err(error) if is_gone(&error) => Ok(0),
        done => done,
    }
}

fn is_gone(error: &anyhow::Error) -> bool {
    let error = error.downcast_ref::<io::Error>();
    error.is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe)
}

fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs())
}

fn host() -> String {
    let mut name = [0u8; 256];
    // SAFETY: the buffer is that long, and stays terminated.
    unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len() - 1) };
    let end = name.iter().position(|byte| *byte == 0).unwrap_or(0);
    String::from_utf8_lossy(&name[..end]).into_owned()
}

/// Never the same for two machines that share these files. It stays the same while a laptop
/// changes networks, which can change its name.
fn machine() -> &'static str {
    static MACHINE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    MACHINE.get_or_init(this_machine)
}

fn this_machine() -> String {
    #[cfg(target_os = "macos")]
    {
        let mut id = [0u8; 16];
        let wait = libc::timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        // SAFETY: both live throughout the call, and the first one has room for an ID.
        if unsafe { libc::gethostuuid(id.as_mut_ptr(), &wait) } == 0 {
            return id.iter().map(|byte| format!("{byte:02x}")).collect();
        }
    }
    #[cfg(target_os = "linux")]
    if let Ok(id) = fs::read_to_string("/etc/machine-id") {
        // Virtual machines that are copies of each other can have the same.
        return format!("{} {}", id.trim(), host());
    }
    host()
}

fn home() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let home = home.filter(|home| home.is_absolute());
    home.context("HOME is not set")
}

/// Not `XDG_STATE_HOME`, as a login that only runs a command may not have it.
fn root() -> Result<PathBuf> {
    Ok(home()?.join(JOBS))
}

/// Makes it if it is not there. What jobs print is for nobody else.
fn make_root() -> Result<PathBuf> {
    let root = root()?;
    let made = (fs::DirBuilder::new().recursive(true).mode(0o700)).create(&root);
    made.with_context(|| format!("create {}", root.display()))?;
    Ok(root)
}

/// Nobody ever sees half of `value`.
pub(crate) fn replace(path: &Path, value: &impl Serialize) -> Result<()> {
    replace_with(path, &serde_json::to_vec(value)?, false)
}

/// The same for these bytes, and for one that is to `last` if the power fails.
fn replace_with(path: &Path, bytes: &[u8], last: bool) -> Result<()> {
    let new = path.with_extension("new");
    let mut options = OpenOptions::new();
    let options = options.write(true).create(true).truncate(false).mode(0o600);
    let write = || {
        let mut file = options.open(&new)?;
        // In this order, it can use the room that is there on a disk that is full.
        file.write_all(bytes)?;
        file.set_len(bytes.len() as u64)?;
        if last {
            file.sync_all()?;
        }
        fs::rename(&new, path)
    };
    write().with_context(|| format!("write {}", path.display()))
}

/// None if it is not there. Then nobody has written it.
fn read<T: for<'a> Deserialize<'a>>(path: &Path) -> Result<Option<T>> {
    let read = || match fs::read(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        bytes => anyhow::Ok(Some(serde_json::from_slice(&bytes?)?)),
    };
    read().with_context(|| format!("read {}", path.display()))
}

/// The directory of a job.
struct Dir(PathBuf);

impl Dir {
    fn open(id: &str) -> Result<Self> {
        let is_plain = !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_alphanumeric());
        let dir = Self(root()?.join(id));
        let is_there = is_plain && dir.job()?.is_some();
        ensure!(is_there, "there is no job {id} on {}", host());
        Ok(dir)
    }

    /// All that there are here.
    fn all() -> Result<Vec<Self>> {
        let entries = match fs::read_dir(root()?) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            entries => entries.context("read the list of jobs")?,
        };
        let mut all = Vec::new();
        for entry in entries {
            let entry = entry?;
            // One that is being made has a dot, and `servers` is a file.
            if entry.file_type()?.is_dir()
                && !entry.file_name().as_encoded_bytes().starts_with(b".")
            {
                all.push(Self(entry.path()));
            }
        }
        Ok(all)
    }

    fn id(&self) -> String {
        let name = self.0.file_name().unwrap_or_default();
        name.to_string_lossy().into_owned()
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn job(&self) -> Result<Option<Job>> {
        read(&self.file("job.json"))
    }

    fn outcome(&self) -> Result<Option<Outcome>> {
        read(&self.file("result.json"))
    }

    /// Whether the runner is there.
    fn is_held(&self) -> Result<bool> {
        let lock = File::open(self.file("lock")).context("open the job's lock")?;
        // Several can look at once. The runner has had its own before anybody could.
        // SAFETY: the descriptor is open.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
            return Ok(false);
        }
        let error = io::Error::last_os_error();
        match error.kind() {
            io::ErrorKind::WouldBlock => Ok(true),
            _ => Err(error).context("look at the job's lock"),
        }
    }

    /// The session, if a runner that was killed has left anything in it.
    fn left(&self) -> Result<Option<libc::pid_t>> {
        let Some(session) = read::<Session>(&self.file("session.json"))? else {
            return Ok(None);
        };
        let is_left = session.boot == processes::boot()? && processes::is_left(session.id)?;
        Ok(is_left.then_some(session.id))
    }

    /// For what only the machine can do on which the job is, unless that has ended.
    fn ours(&self) -> Result<Job> {
        let job = self.job()?.context("the job was removed")?;
        ensure!(job.format <= FORMAT, "a newer version has started this job");
        let is_ours = job.machine == machine() || self.outcome()?.is_some();
        ensure!(
            is_ours,
            "only {} can do that, where the job is. If that is gone, delete {} there",
            job.host,
            self.0.display()
        );
        Ok(job)
    }

    /// How the job is, and how it ended if it has. Fails if that cannot be read.
    fn state(&self, job: &Job) -> Result<(State, Option<Outcome>)> {
        if job.format > FORMAT {
            return Ok((State::Unknown, None));
        }
        // In this order: the runner says how it ended before it lets go.
        let is_held = self.is_held();
        let outcome = self.outcome()?;
        let state = match &outcome {
            Some(outcome) if outcome.cancelled => State::Cancelled,
            Some(outcome) if outcome.code == 0 => State::Done,
            Some(_) => State::Failed,
            None if matches!(is_held, Ok(true)) => State::Running,
            // Locks need not reach other machines.
            None if job.machine != machine() => State::Unknown,
            // This is for good, and need not be looked for again.
            None if self.file("lost").exists() => State::Lost,
            None => {
                is_held?;
                match self.left()? {
                    Some(_) => State::Running,
                    None => State::Lost,
                }
            }
        };
        Ok((state, outcome))
    }

    /// None if somebody has just removed it, or if it is no job.
    fn entry(&self) -> Option<Entry> {
        let now = now();
        let id = self.id();
        let log = self.file("log").to_string_lossy().into_owned();
        let Ok(job) = self.job() else {
            return Some(Entry {
                id,
                name: String::new(),
                state: State::Unknown,
                code: None,
                age: 0,
                ended: None,
                elsewhere: None,
                status: None,
                silent: None,
                command: None,
                directory: None,
                log,
            });
        };
        let job = job?;
        let (state, outcome) = self.state(&job).unwrap_or((State::Unknown, None));
        // Without its files, one that was just removed looks as if it was lost.
        self.job().ok()??;
        Some(Entry {
            id,
            state,
            code: outcome.as_ref().map(|outcome| outcome.code),
            age: now.saturating_sub(job.began),
            ended: outcome.map(|outcome| now.saturating_sub(outcome.ended)),
            elsewhere: (state == State::Unknown && job.machine != machine()).then_some(job.host),
            name: job.name,
            status: read(&self.file("status.json")).ok().flatten(),
            silent: (state == State::Running).then(|| self.silent()).flatten(),
            command: job.command,
            directory: job.directory,
            log,
        })
    }

    /// Seconds since the command last wrote anything that others can see.
    fn silent(&self) -> Option<u64> {
        let modified = |name| fs::metadata(self.file(name)).and_then(|file| file.modified());
        let files = ["log", "status.json"].into_iter();
        let last = files.filter_map(|name| modified(name).ok()).max()?;
        Some(last.elapsed().map_or(0, |since| since.as_secs()))
    }

    /// False if somebody has removed it.
    fn is_running(&self) -> Result<bool> {
        let Some(job) = self.job()? else {
            return Ok(false);
        };
        let state = self
            .state(&job)
            .context("tell whether the job still runs")?;
        Ok(state.0 == State::Running)
    }

    fn remove(&self) -> Result<()> {
        // Nobody finds it any more while its files go.
        let name = self.0.file_name().context("no name")?.to_string_lossy();
        let hidden = self.0.with_file_name(format!(".old-{name}"));
        // A disk that is full may have no room for the longer name.
        let there = fs::rename(&self.0, &hidden).map_or(&self.0, |()| &hidden);
        Ok(fs::remove_dir_all(there)?)
    }
}

/// Forget what ended long ago, and what is left of starts and removals that were
/// interrupted. Returns the others.
fn forget_old() -> Result<Vec<Entry>> {
    let is_older = |path: &Path, limit| {
        let modified = fs::metadata(path).and_then(|metadata| metadata.modified());
        let age = modified.ok().and_then(|modified| modified.elapsed().ok());
        age.is_some_and(|age| age > limit)
    };
    let is_old = |path: &Path| is_older(path, KEPT);
    let mut kept = Vec::new();
    for dir in Dir::all()? {
        let Some(entry) = dir.entry() else { continue };
        let goes = match entry.state {
            State::Running | State::Unknown => false,
            // Nobody knows when it ended. So whoever had it run gets that long to see it.
            State::Lost if dir.file("lost").exists() => is_old(&dir.file("lost")),
            State::Lost => {
                let _ = File::create(dir.file("lost"));
                false
            }
            _ => entry.ended.is_some_and(|ended| ended > KEPT.as_secs()),
        };
        if !(goes && dir.remove().is_ok()) {
            kept.push(entry);
        }
    }
    let entries = root().and_then(|root| Ok(fs::read_dir(root)?));
    for entry in entries.into_iter().flatten().flatten() {
        let name = entry.file_name();
        let name = name.as_encoded_bytes();
        let is_rest = name.starts_with(b".new-") || name.starts_with(b".old-");
        if is_rest && is_old(&entry.path()) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
    let starts = root().and_then(|root| Ok(fs::read_dir(root.join(STARTS))?));
    for start in starts.into_iter().flatten().flatten() {
        if is_older(&start.path(), STARTED) {
            let _ = fs::remove_file(start.path());
        }
    }
    Ok(kept)
}

/// The file that this `variable` names, if this process runs as a job. Others use such names
/// as well, and mean something else.
pub(crate) fn job_file(variable: &str, name: &str) -> Option<PathBuf> {
    let file = PathBuf::from(std::env::var_os(variable)?);
    let is_ours = file.is_absolute()
        && file.file_name().is_some_and(|own| own == name)
        && file.with_file_name("job.json").is_file();
    is_ours.then_some(file)
}
